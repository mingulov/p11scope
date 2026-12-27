
/// The live linked `--system --key-operations` client ends with a
/// successful `C_Finalize` that its first seal certifies and publishes.
/// `--system` always has later activity: another image's call starts a
/// further quantum, which seals every Joint target again, including the
/// finalized one. That era is completed history: the further seal
/// succeeds with nothing new and the section stays Populated. Before the
/// fix the further seal hit the model's ended domain, refused it as
/// `DomainEnded` and ended the feed as a proof-refused fallback.
#[test]
fn joint_machine_sealed_finalize_stays_populated_across_later_quantum() {
    use crate::key_operation_projection::ObsStatus;

    let functions = [
        "C_Initialize",
        "C_OpenSession",
        "C_GenerateKeyPair",
        "C_SignInit",
        "C_CloseAllSessions",
        "C_Finalize",
    ];
    let mut scene = MachineScene::with_initial_files_and_functions(1, &[0], &functions, true);
    let child = OwnedStoppedChild::new();
    add_initial_machine_image(
        &mut scene,
        child.id(),
        ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        },
    );
    let pid = std::process::id();
    for (sequence, name) in functions.iter().enumerate() {
        scene.scene.push(pid, 0, name, sequence as u64 + 1);
    }
    scene.machine.begin_commit(true).unwrap();
    scene.published_labeled("finalize-q1", None);
    let _ = scene.poll_commit(0);
    let registry = scene.scene.real.scene.coordinator.registry();
    let first = registry.joint_observations(registry.published_revision());
    assert_eq!(
        (registry.joint_feeds(), first.status, first.reason),
        (1, ObsStatus::Populated, "none"),
        "the first quantum certifies the whole client, C_Finalize included"
    );
    let revision_q1 = registry.published_revision();
    // Another image's activity: the next quantum seals again.
    scene.scene.push(child.id(), 0, "C_Initialize", 1);
    scene.machine.begin_commit(false).unwrap();
    publish_followup(&mut scene, "finalize-q2");
    let registry = scene.scene.real.scene.coordinator.registry();
    assert!(
        registry.published_revision() > revision_q1,
        "the later quantum published"
    );
    let reasons: Vec<String> = registry
        .gaps()
        .iter()
        .map(|gap| gap.reason.clone())
        .collect();
    assert!(
        !reasons
            .iter()
            .any(|reason| reason.contains("domain_ended") || reason.contains("DomainEnded")),
        "a sealed successful C_Finalize is not a refusal: {reasons:?}"
    );
    let later = registry.joint_observations(registry.published_revision());
    assert_eq!(
        (later.status, later.reason),
        (ObsStatus::Populated, "none"),
        "the finalized era stays populated: gaps {reasons:?}"
    );
}

use crate::discovery::caller_registry::CallerId;
use crate::semantics_key_use::FeedMode;

/// Every Joint-birth refusal disclosed so far, committed (expanded by
/// repeats) and still staged, as (caller, reason).
fn birth_refusals(scene: &MachineScene) -> Vec<(Option<CallerId>, String)> {
    let registry = scene.scene.real.scene.coordinator.registry();
    let subject = crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT;
    let mut reasons = Vec::new();
    for (gap, repeats) in registry.gaps().iter().zip(registry.gap_repeats()) {
        if gap.subject == subject {
            for _ in 0..*repeats {
                reasons.push((gap.caller, gap.reason.clone()));
            }
        }
    }
    reasons.extend(
        registry
            .staged_gaps_for_test()
            .into_iter()
            .filter(|gap| gap.subject == subject)
            .map(|gap| (gap.caller, gap.reason)),
    );
    reasons
}

/// (feed mode, pre-birth direct reductions) of one caller's instances.
fn caller_feeds(scene: &MachineScene, caller: CallerId) -> Vec<(FeedMode, u64)> {
    scene
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .filter(|record| record.caller == caller)
        .map(|record| (record.feed.mode(), record.feed.pre_attach_direct()))
        .collect()
}

/// Late browser beside a busy background caller (FF-FIRST-BG): the
/// background caller's calls drive the passes while the newly mapped
/// browser makes none, so the browser's `New` sighting offers no
/// birth (a call-less sighting stays silent and armed). Its first
/// call lands in a later pass. The observation in that pass must
/// still carry a birth: the browser's first registration then
/// selects Joint from an exec-marker birth whose cut precedes every
/// record of its image. Without it the browser registers S1Only and
/// per-key tracking never starts for the run, which is the
/// `bootstrap_unavailable` cell failure.
#[test]
fn joint_machine_first_call_after_unadmitted_sighting_still_births_joint() {
    use crate::semantics_objects::journal::BirthKind;
    let mut scene = MachineScene::with_initial_files(1, &[0], false);
    let browser_pid = std::process::id();
    let bg = OwnedStoppedChild::new();
    add_initial_machine_image(
        &mut scene,
        bg.id(),
        ImageIdentity {
            task_cookie: 72,
            exec_id: 0,
        },
    );
    let browser = scene
        .scene
        .real
        .scene
        .coordinator
        .adapter()
        .live_id(browser_pid)
        .unwrap();
    let bg_caller = scene
        .scene
        .real
        .scene
        .coordinator
        .adapter()
        .live_id(bg.id())
        .unwrap();
    // Quiet browser passes: only the background caller calls.
    for (pass, sequence) in [(0, 1), (1, 2), (2, 3)] {
        scene.scene.push(bg.id(), 0, "C_SignInit", sequence);
        scene.published_labeled(&format!("bg-pass-{pass}"), None);
    }
    let quiet = birth_refusals(&scene);
    assert!(
        !quiet.iter().any(|(caller, _)| *caller == Some(browser)),
        "precondition: the browser's call-less sighting stays silent: refusals={quiet:?} births={:?}",
        scene.native.birth_outcomes
    );
    // The sighting's coverage registers the browser's instance with no
    // birth: S1Only, with no call of any kind yet.
    assert_eq!(
        caller_feeds(&scene, browser),
        vec![(FeedMode::S1Only, 0)],
        "precondition: the browser registered at its sighting, S1Only"
    );
    assert_eq!(
        scene
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter(|record| record.caller == browser)
            .map(|record| (record.api_returns, record.feed.reduced()))
            .collect::<Vec<_>>(),
        vec![(None, 0)],
        "precondition: no browser call has been reduced"
    );
    assert_eq!(
        caller_feeds(&scene, bg_caller)
            .iter()
            .map(|(mode, _)| *mode)
            .collect::<Vec<_>>(),
        vec![FeedMode::Joint],
        "control: the background caller called in its sighting pass and is Joint"
    );
    let births_before = scene.native.birth_outcomes.len();

    // The browser's first call (a modelled, affecting one) arrives in
    // a later pass, beside the background caller's next call.
    scene.scene.push(bg.id(), 0, "C_SignInit", 4);
    scene.scene.push(browser_pid, 0, "C_CreateObject", 1);
    scene.published_labeled("browser-first-call", None);
    let refusals = birth_refusals(&scene);
    assert_eq!(
        scene.native.birth_outcomes[births_before..]
            .iter()
            .filter(|(file, result)| *file == 0 && *result == Ok(BirthKind::ExecMarker))
            .count(),
        1,
        "the first-call pass births the browser from its exec marker: births={:?} refusals={refusals:?}",
        scene.native.birth_outcomes
    );
    assert_eq!(
        caller_feeds(&scene, browser),
        vec![(FeedMode::Joint, 0)],
        "the browser's first registration selects Joint, with no pre-birth call: refusals={refusals:?}"
    );
    assert_eq!(
        scene.scene.real.scene.coordinator.registry().joint_feeds(),
        2
    );
    // Quiet retries add no repeated no-admission disclosure, and the
    // birth adds no refusal of its own for the browser.
    let browser_refusals = |list: &[(Option<CallerId>, String)]| {
        list.iter()
            .filter(|(caller, _)| *caller == Some(browser))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        browser_refusals(&refusals),
        browser_refusals(&quiet),
        "refusals={refusals:?}"
    );
}

/// Machine cadence: a seal stalled in Audited re-observes one
/// take-raced key before its next attempt. The wedged commit
/// pends without progress; the credited step drains the queued
/// interest (a stale slot drops without scanning) while the
/// service still yields Pending. Scanning and stash content ride
/// the capture-level step twins; this twin pins the Audited
/// wiring only.
#[test]
fn joint_audited_retry_sweeps_queued_take_refresh() {
    let mut scene = primed_scene(1);
    scene
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 100);
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Auditing", "Negative", "Audited"]);
    for _ in 0..8 {
        if phase_of(&scene) == "Audited" {
            break;
        }
        scene
            .service(1)
            .expect("setup service must succeed before the event");
    }
    assert_eq!(
        phase_of(&scene),
        "Audited",
        "precondition: the seal stalls in Audited"
    );
    scene.machine.pose_no_progress_poll_for_test(true);
    // A stale take-refresh interest: slot 99 resolves nowhere, so
    // the credited step drains it without scanning.
    {
        let held = scene.scene.real.h0.0.borrow();
        held.capture.request_partition_refresh(
            ImageIdentity {
                task_cookie: 71,
                exec_id: 0,
            },
            0,
            99,
            std::process::id(),
        );
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            1,
            "precondition: the raced take queued its key"
        );
    }
    for _ in 0..4 {
        let outcome = scene
            .service(10)
            .expect("a wedged Audited poll yields Pending");
        assert!(
            matches!(
                outcome,
                crate::inventory_semantics::JointServiceProgress::Pending
            ),
            "the hook keeps the Pending yield"
        );
    }
    {
        let held = scene.scene.real.h0.0.borrow();
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            0,
            "the Audited retry swept the queued interest"
        );
        assert_eq!(
            held.capture.take_refresh_scans(),
            0,
            "a stale slot drains without scanning"
        );
    }
    assert_eq!(phase_of(&scene), "Audited");
}

/// A pass with one step spends it on the try and leaves the queued key
/// without any new I/O; the next passes with one step scan the key.
#[test]
fn joint_audited_retry_preserves_refresh_on_exhausted_credit() {
    let mut scene = primed_scene(1);
    scene
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 100);
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Auditing", "Negative", "Audited"]);
    for _ in 0..8 {
        if phase_of(&scene) == "Audited" {
            break;
        }
        scene
            .service(1)
            .expect("setup service must succeed before the event");
    }
    assert_eq!(
        phase_of(&scene),
        "Audited",
        "precondition: the seal stalls in Audited"
    );
    scene.machine.pose_no_progress_poll_for_test(true);
    let (image, file, slot, pid) = {
        let held = scene.scene.real.h0.0.borrow();
        let slot = held
            .io
            .endpoints
            .iter()
            .find(|(_, _, endpoint)| endpoint.file_slot == 0)
            .map(|(slot, _, _)| *slot)
            .expect("a real attachment slot for file 0");
        (
            ImageIdentity {
                task_cookie: 71,
                exec_id: 0,
            },
            0,
            slot,
            std::process::id(),
        )
    };
    {
        let held = scene.scene.real.h0.0.borrow();
        held.capture
            .request_partition_refresh(image, file, slot, pid);
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            1,
            "precondition: the raced take queued its key"
        );
    }
    let scans_before = scene.scene.real.h0.0.borrow().capture.take_refresh_scans();
    let io_before = scene.scene.real.h0.0.borrow().io.scan_results.len();
    let leaves_before = scene.scene.real.h0.0.borrow().io.script.spy.leaves();
    let outcome = scene
        .service(1)
        .expect("a wedged Audited poll yields Pending");
    assert!(
        matches!(
            outcome,
            crate::inventory_semantics::JointServiceProgress::Pending
        ),
        "the hook keeps the Pending yield"
    );
    {
        let held = scene.scene.real.h0.0.borrow();
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            1,
            "exhausted credit preserves the scannable interest"
        );
        assert_eq!(
            held.capture.take_refresh_scans(),
            scans_before,
            "exhausted credit scans nothing"
        );
        assert_eq!(
            held.io.scan_results.len(),
            io_before,
            "exhausted credit does zero new I/O"
        );
        assert_eq!(
            held.io.script.spy.leaves(),
            leaves_before,
            "exhausted credit reads no storage, health or custody"
        );
    }
    assert_eq!(phase_of(&scene), "Audited");
    for _ in 0..40 {
        let outcome = scene.service(1).expect("the next credited steps run");
        assert!(
            matches!(
                outcome,
                crate::inventory_semantics::JointServiceProgress::Pending
            ),
            "the credited retry still yields Pending"
        );
    }
    {
        let held = scene.scene.real.h0.0.borrow();
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            0,
            "the credited steps drain the interest"
        );
        assert!(
            held.capture.take_refresh_scans() > scans_before,
            "the credited steps scan the key"
        );
        assert!(
            held.io.scan_results.len() > io_before,
            "the credited steps do I/O"
        );
    }
}

/// Machine cadence respects its service deadline: a past-deadline
/// Audited poll preserves its scannable queued key with zero new
/// I/O, while the next live-deadline step scans it.
#[test]
fn joint_audited_retry_preserves_refresh_on_past_deadline() {
    let mut scene = primed_scene(1);
    scene
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 100);
    scene.machine.begin_commit(true).unwrap();
    reach_any(&mut scene, &["Auditing", "Negative", "Audited"]);
    for _ in 0..8 {
        if phase_of(&scene) == "Audited" {
            break;
        }
        scene
            .service(1)
            .expect("setup service must succeed before the event");
    }
    assert_eq!(
        phase_of(&scene),
        "Audited",
        "precondition: the seal stalls in Audited"
    );
    scene.machine.pose_no_progress_poll_for_test(true);
    let (image, file, slot, pid) = {
        let held = scene.scene.real.h0.0.borrow();
        let slot = held
            .io
            .endpoints
            .iter()
            .find(|(_, _, endpoint)| endpoint.file_slot == 0)
            .map(|(slot, _, _)| *slot)
            .expect("a real attachment slot for file 0");
        (
            ImageIdentity {
                task_cookie: 71,
                exec_id: 0,
            },
            0,
            slot,
            std::process::id(),
        )
    };
    {
        let held = scene.scene.real.h0.0.borrow();
        held.capture
            .request_partition_refresh(image, file, slot, pid);
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            1,
            "precondition: the raced take queued its key"
        );
    }
    let scans_before = scene.scene.real.h0.0.borrow().capture.take_refresh_scans();
    let io_before = scene.scene.real.h0.0.borrow().io.scan_results.len();
    let leaves_before = scene.scene.real.h0.0.borrow().io.script.spy.leaves();
    let past = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("a past service deadline");
    for _ in 0..2 {
        let outcome = scene
            .service_until(10, past)
            .expect("a past-deadline Audited poll yields Pending");
        assert!(
            matches!(
                outcome,
                crate::inventory_semantics::JointServiceProgress::Pending
            ),
            "the hook keeps the Pending yield"
        );
    }
    {
        let held = scene.scene.real.h0.0.borrow();
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            1,
            "a past deadline preserves the scannable interest"
        );
        assert_eq!(
            held.capture.take_refresh_scans(),
            scans_before,
            "a past deadline scans nothing"
        );
        assert_eq!(
            held.io.scan_results.len(),
            io_before,
            "a past deadline does zero new I/O"
        );
        assert_eq!(
            held.io.script.spy.leaves(),
            leaves_before,
            "a past deadline reads no storage, health or custody"
        );
    }
    assert_eq!(phase_of(&scene), "Audited");
    // The first may be the turn of the try.
    for _ in 0..2 {
        let outcome = scene
            .service(10)
            .expect("the next live-deadline steps run");
        assert!(
            matches!(
                outcome,
                crate::inventory_semantics::JointServiceProgress::Pending
            ),
            "the live-deadline retry still yields Pending"
        );
    }
    {
        let held = scene.scene.real.h0.0.borrow();
        assert_eq!(
            held.capture.refresh_interest_count_for_test(),
            0,
            "the live-deadline steps drain the interest"
        );
        assert!(
            held.capture.take_refresh_scans() > scans_before,
            "the live-deadline steps scan the key"
        );
    }
}

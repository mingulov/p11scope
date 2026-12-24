//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Cgroup trace ticket-budget class: read exhaustion must resume on the
//! next pass, never park a process for its 60 s registration lease.
//! Deterministic failures (oversize path, dead process, a sample that
//! cannot complete even with a full allowance) keep parking.

use super::*;
use crate::fixture_guard::DieWithParent as _;

fn cgroup_proof() -> ProofSession {
    let scope = Scope::Cgroup {
        id: 1,
        path: "/retained-only".into(),
        dir: Arc::new(std::fs::File::open("/dev/null").unwrap()),
    };
    let proof = ProofSession::test_scope(&scope, true);
    proof.test_set_time(100);
    proof
}

fn fresh_ticket(proof: &ProofSession) -> TraceWorkTicket {
    let now = proof.test_time();
    TraceWorkTicket::test_new(proof.clone(), now, now + 5_000_000)
}

fn ticket_allowance(proof: &ProofSession) -> u32 {
    fresh_ticket(proof).test_reads_remaining().unwrap()
}

/// A live `/bin/sleep` child settled past exec, with its test view.
/// Custody: parent-death armed plus kill/wait on drop.
struct Children(Vec<std::process::Child>);
impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawned_view(id: u32, children: &mut Children) -> crate::process::ProcessView {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("600")
        .die_with_parent()
        .spawn()
        .expect("spawn sleeper");
    let pid = child.id();
    let image = std::fs::canonicalize("/bin/sleep").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == image) {
            break;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "sleeper {pid} exited before settling"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "sleeper {pid} never settled on {image:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let view = crate::process::ProcessView::open(ProcessViewId::for_test(id), pid).unwrap();
    children.0.push(child);
    view
}

/// Register one view at the current clock. The caller witnesses the
/// first CALL afterwards with an event time past registration.
fn registered_candidate(
    proof: &ProofSession,
    view: &crate::process::ProcessView,
) -> CgroupCandidate {
    let mut work = fresh_ticket(proof);
    proof.register_cgroup(view, &mut work).unwrap()
}

fn witness_call(
    proof: &ProofSession,
    view: &crate::process::ProcessView,
    cookie: u64,
    event_ts: u64,
) {
    proof.test_call(view.pid(), event_ts, cookie, 0, proof.test_time());
}

fn sample_os(
    proof: &ProofSession,
    candidate: &mut CgroupCandidate,
    view: &crate::process::ProcessView,
    work: &mut TraceWorkTicket,
    cookie: u64,
) -> Result<(), TraceWorkError> {
    proof.sample_cgroup_from(
        candidate,
        view,
        work,
        &mut OsSample { view },
        || Ok(Some(cookie)),
        |_| panic!("baseline already exists"),
    )
}

/// The sealed fixture must cost exactly what the production OS reader
/// costs per cgroup sample, or tests hide production ticket pressure.
/// Both costs are measured from the code through fresh tickets; the
/// absolute anchor pins the hand-derived production count (1 first
/// permit + 2 cookie sandwich + 10 identity + 2x2 birth + 3 cookie).
#[test]
fn cgroup_budget_fixture_sample_cost_tracks_production() {
    let proof = cgroup_proof();
    proof.test_health(Ok(0), 7, 8).unwrap();
    let mut children = Children(Vec::new());
    let fixture_view = spawned_view(0, &mut children);
    let os_view = spawned_view(1, &mut children);
    let mut fixture_candidate = registered_candidate(&proof, &fixture_view);
    let mut os_candidate = registered_candidate(&proof, &os_view);
    proof.test_set_time(300);
    witness_call(&proof, &fixture_view, 11, 201);
    witness_call(&proof, &os_view, 12, 202);
    let allowance = ticket_allowance(&proof);

    let mut fixture_work = fresh_ticket(&proof);
    proof
        .test_sample_cgroup(
            &mut fixture_candidate,
            &fixture_view,
            &mut fixture_work,
            (b"/owned/fixture", None),
            || Ok(Some(11)),
            |_| panic!("baseline already exists"),
        )
        .unwrap();
    let fixture_cost = allowance - fixture_work.test_reads_remaining().unwrap();

    let mut os_work = fresh_ticket(&proof);
    sample_os(&proof, &mut os_candidate, &os_view, &mut os_work, 12).unwrap();
    let production_cost = allowance - os_work.test_reads_remaining().unwrap();

    assert_eq!(
        fixture_cost, production_cost,
        "fixture sample cost must track the production OS reader"
    );
    assert_eq!(
        production_cost, 20,
        "production cgroup sample: 1 + 2 + 10 + 2x2 + 3 reads"
    );
}

/// Four concurrent samplers at the measured production cost on fresh
/// 32-read tickets. Each pass completes one sample; the victim that
/// starts on the 12-read remainder defers and resumes next pass.
/// Nobody burns a start on shared-budget pressure and nobody parks.
#[test]
fn cgroup_budget_four_production_samplers_complete_without_park() {
    let proof = cgroup_proof();
    proof.test_health(Ok(0), 7, 8).unwrap();
    let mut children = Children(Vec::new());
    let views: Vec<_> = (0..4).map(|id| spawned_view(id, &mut children)).collect();
    let mut candidates: Vec<(CgroupCandidate, u64)> = views
        .iter()
        .enumerate()
        .map(|(index, view)| (registered_candidate(&proof, view), 11 + index as u64))
        .collect();
    proof.test_set_time(300);
    for (index, (_, cookie)) in candidates.iter().enumerate() {
        witness_call(&proof, &views[index], *cookie, 201 + index as u64);
    }
    // Mirrors the Arming pass: fresh ticket per pass, seed order, stop
    // at the first Deferred, resume after the last visited candidate.
    // Visits and phases are elided: they consume no reads and the
    // per-pass visit budget dwarfs four candidates.
    let mut start = 0;
    let mut done = false;
    for _ in 0..12 {
        let mut work = fresh_ticket(&proof);
        let mut last_visited = start;
        for (index, (candidate, cookie)) in candidates.iter_mut().enumerate().skip(start) {
            last_visited = index;
            if proof
                .test_cgroup_snapshot(candidate.id())
                .unwrap()
                .completed
                .is_some()
            {
                continue;
            }
            match sample_os(&proof, candidate, &views[index], &mut work, *cookie) {
                Ok(()) => {}
                Err(TraceWorkError::Deferred) => break,
                Err(TraceWorkError::Unknown(reason)) => {
                    let snapshot = proof.test_cgroup_snapshot(candidate.id()).unwrap();
                    panic!(
                        "candidate {index} failed with {reason:?}: starts={} parked={} problem={:?}",
                        snapshot.starts,
                        snapshot.parked,
                        proof.test_problem(candidate.id())
                    );
                }
            }
        }
        if candidates.iter().all(|(candidate, _)| {
            proof
                .test_cgroup_snapshot(candidate.id())
                .unwrap()
                .completed
                .is_some()
        }) {
            done = true;
            break;
        }
        start = (last_visited + 1) % candidates.len();
    }
    assert!(done, "all four samplers complete within twelve passes");
    for (index, (candidate, _)) in candidates.iter().enumerate() {
        let snapshot = proof.test_cgroup_snapshot(candidate.id()).unwrap();
        assert!(
            !snapshot.parked,
            "candidate {index} parked: starts={} problem={:?}",
            snapshot.starts,
            proof.test_problem(candidate.id())
        );
        assert_eq!(
            snapshot.starts, 1,
            "candidate {index} burns exactly its completing full-ticket start"
        );
    }
}

/// The anti-livelock bound survives the fix: a sample that defers even
/// with a full allowance fails on its own (here a mid-sample frame
/// expiry), burns a start per attempt, and parks after two.
#[test]
fn cgroup_budget_two_full_ticket_deferrals_still_park() {
    let proof = cgroup_proof();
    proof.test_health(Ok(0), 7, 8).unwrap();
    let view =
        crate::process::ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let mut candidate = registered_candidate(&proof, &view);
    proof.test_set_time(300);
    witness_call(&proof, &view, 11, 201);

    let allowance = ticket_allowance(&proof);
    let probe = fresh_ticket(&proof);
    assert_eq!(
        probe.test_reads_remaining().unwrap(),
        allowance,
        "a fresh ticket holds the full allowance"
    );
    let mut spent = probe.clone();
    spent.external_read(&proof).unwrap();
    assert_eq!(
        probe.test_reads_remaining().unwrap(),
        allowance - 1,
        "one consumed read shows on the shared state"
    );
    let full = fresh_ticket(&proof);
    assert!(full.read_allowance_full(), "a fresh ticket reads full");
    assert!(
        !spent.read_allowance_full(),
        "a consumed ticket reads short"
    );

    for attempt in 1u8..=2 {
        let mut work = fresh_ticket(&proof);
        let deadline = proof.test_time() + 5_000_000;
        let mut expire = || proof.test_set_time(deadline);
        let result = proof.test_sample_cgroup(
            &mut candidate,
            &view,
            &mut work,
            (b"/owned/fixture", Some(&mut expire)),
            || Ok(Some(11)),
            |_| panic!("baseline already exists"),
        );
        assert_eq!(result, Err(TraceWorkError::Deferred), "attempt {attempt}");
        let snapshot = proof.test_cgroup_snapshot(candidate.id()).unwrap();
        assert_eq!(snapshot.starts, attempt, "attempt {attempt} burns a start");
        assert_eq!(
            snapshot.parked,
            attempt == 2,
            "second full-ticket deferral parks"
        );
    }
    assert_eq!(
        proof.test_problem(candidate.id()),
        Some(TraceProofUnknown::Budget)
    );
    let mut fresh = fresh_ticket(&proof);
    assert!(
        proof
            .test_sample_cgroup(
                &mut candidate,
                &view,
                &mut fresh,
                (b"/owned/fixture", None),
                || panic!("parked sample cannot restart"),
                |_| panic!("parked sample cannot read health"),
            )
            .is_err()
    );
    assert_eq!(
        proof.test_cgroup_snapshot(candidate.id()).unwrap().starts,
        2
    );
}

/// A Deferred confirmation parks nothing: the same confirm succeeds on
/// a fresh ticket.
#[test]
fn cgroup_budget_confirm_deferral_resumes_unparked() {
    let proof = cgroup_proof();
    proof.test_health(Ok(0), 7, 8).unwrap();
    let view =
        crate::process::ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let mut candidate = registered_candidate(&proof, &view);
    proof.test_set_time(300);
    witness_call(&proof, &view, 11, 201);
    let mut work = fresh_ticket(&proof);
    proof
        .test_sample_cgroup(
            &mut candidate,
            &view,
            &mut work,
            (b"/owned/fixture", None),
            || Ok(Some(11)),
            |_| panic!("baseline already exists"),
        )
        .unwrap();
    let upper = proof.test_time() + 1;
    proof.test_set_time(upper + 1);
    proof.test_call(view.pid(), upper, 11, 0, upper + 1);

    let mut spent = fresh_ticket(&proof);
    while spent.external_read(&proof).is_ok() {}
    assert_eq!(
        proof.test_confirm_cgroup(&mut candidate, &view, &mut spent, || Ok(Some(11))),
        Err(TraceWorkError::Deferred)
    );
    let snapshot = proof.test_cgroup_snapshot(candidate.id()).unwrap();
    assert!(!snapshot.parked && snapshot.arm.is_none());

    let mut fresh = fresh_ticket(&proof);
    proof
        .test_confirm_cgroup(&mut candidate, &view, &mut fresh, || Ok(Some(11)))
        .unwrap();
    assert!(
        proof
            .test_cgroup_snapshot(candidate.id())
            .unwrap()
            .arm
            .is_some()
    );
}

/// A path past the fixed output cap is deterministic Budget, not ticket
/// pressure: retry cannot succeed, so it still parks. The exactly
/// fitting path is the positive twin.
#[test]
fn cgroup_budget_oversize_path_parks_without_ticket_pressure() {
    for (len, fits) in [(4096, true), (4097, false)] {
        let proof = cgroup_proof();
        proof.test_health(Ok(0), 7, 8).unwrap();
        let view =
            crate::process::ProcessView::open(ProcessViewId::for_test(0), std::process::id())
                .unwrap();
        let mut candidate = registered_candidate(&proof, &view);
        proof.test_set_time(300);
        witness_call(&proof, &view, 11, 201);
        let link = vec![b'a'; len];
        let mut work = fresh_ticket(&proof);
        let result = proof.test_sample_cgroup(
            &mut candidate,
            &view,
            &mut work,
            (&link, None),
            || Ok(Some(11)),
            |_| panic!("baseline already exists"),
        );
        let snapshot = proof.test_cgroup_snapshot(candidate.id()).unwrap();
        if fits {
            assert!(result.is_ok(), "a fitting path completes");
            assert!(!snapshot.parked && snapshot.completed.is_some());
        } else {
            assert_eq!(
                result,
                Err(TraceWorkError::Unknown(TraceProofUnknown::Budget))
            );
            assert!(snapshot.parked && snapshot.completed.is_none());
            assert_eq!(snapshot.starts, 1);
            assert_eq!(
                proof.test_problem(candidate.id()),
                Some(TraceProofUnknown::Budget)
            );
        }
    }
}

/// PATH_CAP exhaustion refuses the sample transaction as Deferred
/// before any transaction start: no start is burned, nothing parks,
/// and the same sample completes after the release.
#[test]
fn cgroup_budget_capacity_refusal_defers_without_park() {
    let proof = cgroup_proof();
    let view =
        crate::process::ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let mut work = fresh_ticket(&proof);
    let mut candidate = proof.register_cgroup(&view, &mut work).unwrap();
    proof.test_set_time(300);
    proof.test_call(view.pid(), 201, 11, 0, 300);
    proof.test_health(Ok(0), 7, 8).unwrap();
    let mut held = Vec::new();
    while let Ok(reservation) = proof.reserve(4096) {
        held.push(reservation);
    }
    assert!(!held.is_empty(), "the pool must actually fill");

    let mut work = fresh_ticket(&proof);
    assert_eq!(
        proof.test_sample_cgroup(
            &mut candidate,
            &view,
            &mut work,
            (b"/owned/fixture", None),
            || panic!("refused transaction reads no cookie"),
            |_| panic!("refused transaction reads no health"),
        ),
        Err(TraceWorkError::Deferred)
    );
    let snapshot = proof.test_cgroup_snapshot(candidate.id()).unwrap();
    assert_eq!(snapshot.starts, 0);
    assert!(!snapshot.parked && snapshot.completed.is_none());

    drop(held);
    let mut fresh = fresh_ticket(&proof);
    proof
        .test_sample_cgroup(
            &mut candidate,
            &view,
            &mut fresh,
            (b"/owned/fixture", None),
            || Ok(Some(11)),
            |_| panic!("baseline already exists"),
        )
        .unwrap();
    assert!(
        proof
            .test_cgroup_snapshot(candidate.id())
            .unwrap()
            .completed
            .is_some()
    );
}

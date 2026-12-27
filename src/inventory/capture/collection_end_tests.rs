//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the plain and the cgroup wait for a collection share, and the ends
//! in which they differ.
use super::wedged_collection_tests::{block_on_pipe, blocking_pipe, collect_with_timeout};
use super::*;
use std::time::{Duration, Instant};

#[test]
fn cgroup_wait_names_a_passed_deadline_while_collecting() {
    // The cgroup wait says that the run deadline passed while it still
    // collects, as the plain wait does. The wedge never returns, so
    // no scripted collection value is needed; the parked tail dies quietly
    // with the suite instead of failing it.
    let (read_fd, write) = blocking_pipe();
    let job: CgroupCollectJob = Box::new(move || {
        block_on_pipe(read_fd);
        std::thread::park();
        unreachable!("the wait abandoned this worker first");
    });
    let (outcome, noted) = collect_with_timeout(Duration::from_secs(5), move || {
        take_collection_deadline_noted_for_test();
        let outcome = collect_cgroup_off_thread(
            job,
            Duration::from_millis(1),
            &mut || {},
            Some(Instant::now() - Duration::from_secs(1)),
            &|| false,
            Duration::from_millis(50),
            Duration::from_millis(50),
            &CollectionProgress::new(),
        );
        (outcome, take_collection_deadline_noted_for_test())
    })
    .expect("the wait stays bounded");
    drop(write);
    assert!(
        matches!(
            outcome,
            CollectionOutcome::Abandoned(CollectionAbandonCause::Deadline)
        ),
        "a wedged cgroup worker abandons past the deadline"
    );
    assert!(
        noted,
        "the cgroup wait never names the passed deadline while collecting"
    );
}

#[test]
fn legacy_spawn_failure_keeps_the_system_reason() {
    // The kept behavior the cgroup wait must match: a refused armed wait
    // prints the system's reason (recorded here; stderr in production).
    spawn_failure_line_test::take_recorded();
    let outcome = worker_spawn_test::fail_next(|| {
        collect_off_thread_with_deadline(
            || 7,
            Duration::from_millis(1),
            &mut || {},
            None,
            &|| false,
            Duration::from_millis(50),
            Duration::from_millis(50),
            &CollectionProgress::new(),
        )
    });
    assert!(
        matches!(outcome, CollectionOutcome::SpawnFailed),
        "a failed spawn refuses as a spawn failure"
    );
    assert_eq!(
        spawn_failure_line_test::take_recorded().as_deref(),
        Some(
            "p11scope: skipping this pass's collection (its worker thread could not be \
             spawned: injected collection spawn failure); the report publishes prior passes \
             with a named gap"
        ),
        "the refusal keeps the system's reason"
    );
}

#[test]
fn cgroup_spawn_failure_keeps_the_system_reason() {
    // Beside its Spawn gap the cgroup wait prints the system's reason, as
    // the plain wait does. The failure is injected.
    spawn_failure_line_test::take_recorded();
    let outcome = worker_spawn_test::fail_next(|| {
        collect_cgroup_off_thread(
            Box::new(|| unreachable!("the job never runs")),
            Duration::from_millis(1),
            &mut || {},
            None,
            &|| false,
            Duration::from_millis(50),
            Duration::from_millis(50),
            &CollectionProgress::new(),
        )
    });
    assert!(
        matches!(
            outcome,
            CollectionOutcome::Completed(Err(CgroupJobFailure::Spawn))
        ),
        "a failed cgroup spawn refuses as its Spawn gap"
    );
    let line = spawn_failure_line_test::take_recorded();
    assert!(
        line.as_deref()
            .is_some_and(|line| line.contains("injected collection spawn failure")),
        "the cgroup wait dropped the system's reason: {line:?}"
    );
}

#[test]
fn legacy_worker_panic_resumes_on_the_waiter() {
    // The plain wait's choice: a worker panic passes through — the
    // waiter resumes it instead of naming a gap.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        collect_off_thread_with_deadline(
            || -> u32 { panic!("boom") },
            Duration::from_millis(1),
            &mut || {},
            None,
            &|| false,
            Duration::from_millis(50),
            Duration::from_millis(50),
            &CollectionProgress::new(),
        )
    }));
    let panic = match outcome {
        Err(panic) => panic,
        Ok(_) => panic!("a legacy worker panic resumes on the waiter"),
    };
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"boom"),
        "the waiter's panic is the worker's"
    );
}

#[test]
fn cgroup_worker_panic_becomes_the_named_gap() {
    // The cgroup wait's choice: a worker panic becomes the named Panic
    // gap instead of passing through.
    let job: CgroupCollectJob = Box::new(|| panic!("boom"));
    let outcome = collect_cgroup_off_thread(
        job,
        Duration::from_millis(1),
        &mut || {},
        None,
        &|| false,
        Duration::from_millis(50),
        Duration::from_millis(50),
        &CollectionProgress::new(),
    );
    assert!(
        matches!(
            outcome,
            CollectionOutcome::Completed(Err(CgroupJobFailure::Panic))
        ),
        "a cgroup worker panic becomes the named gap"
    );
}

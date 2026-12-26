
/// Without comparable clock origins no userspace sample can express
/// the kernel budget: refuse instead of bricking every query (under
/// a negative offset) or silently disabling the kernel deadline
/// (under a positive one).
#[test]
fn deadline_without_comparable_origins_refuses() {
    // Injected clock: the budget is exactly start + window.
    let now = Instant::now();
    let future = now + Duration::from_secs(60);
    assert_eq!(
        conservative_deadline_with_at(future, false, Some(1_000_000_007), now),
        Err(ImageQueryRefusal::Deadline)
    );
    assert_eq!(
        conservative_deadline_with_at(future, true, Some(1_000_000_007), now),
        Ok(1_000_000_007 + 60_000_000_000),
        "deadline is exactly the injected start plus the window"
    );
    // No clock sample refuses either way.
    assert_eq!(
        conservative_deadline_with_at(future, true, None, now),
        Err(ImageQueryRefusal::Deadline)
    );
    // An expired budget refuses even with comparable origins.
    assert_eq!(
        conservative_deadline_with_at(
            future,
            true,
            Some(1_000_000_007),
            future + Duration::from_secs(1),
        ),
        Err(ImageQueryRefusal::Deadline)
    );
    // The live-now wrapper delegating to the injected core
    // (pinned): its gate and missing-sample refusals are exact
    // without any live-clock timing, because both are decided
    // before the remaining window is consulted.
    assert_eq!(
        conservative_deadline_with(future, false, Some(1_000_000_007)),
        Err(ImageQueryRefusal::Deadline)
    );
    assert_eq!(
        conservative_deadline_with(future, true, None),
        Err(ImageQueryRefusal::Deadline)
    );
}

/// The terminal lookup behind `ImageQueryOwner::query`: the
/// recorded block — distinct from the installed control, a
/// default, and every clean candidate — reaches the finish
/// unchanged; an unreadable lookup refuses Stream.
#[test]
fn finish_recorded_query_forwards_the_recorded_completion() {
    use ImageQueryRefusal::{Deadline, Stream};
    let domain = NativeDomainId::mint();
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let recorded = |failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 55_055,
        emitted: 66_066,
        failed,
    };
    let requested = [50_501u64, 77_777];
    let generation = 606_060u64;
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(recorded(3)),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Deadline),
        "recorded deadline trip reaches the finish"
    );
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(recorded(2)),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Deadline),
        "recorded visits trip reaches the finish"
    );
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(recorded(1)),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Stream),
        "recorded generic failure stays Stream"
    );
    assert_eq!(
        finish_recorded_query::<u32>(
            Err(424_242),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Stream),
        "unreadable recorded block refuses Stream"
    );
    let clean = QueryControl {
        emitted: 2,
        visits: 54_321,
        ..recorded(0)
    };
    let mut bytes = vec![0u8; 3 * ROW_LEN];
    let put_u64 = |bytes: &mut [u8], at: usize, value: u64| {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    let put_u32 = |bytes: &mut [u8], at: usize, value: u32| {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u64(&mut bytes, 0, generation);
    put_u64(&mut bytes, 8, 50_501);
    put_u64(&mut bytes, 16, 1_001_001);
    put_u64(&mut bytes, 24, 222_222);
    put_u32(&mut bytes, 36, 1);
    put_u64(&mut bytes, 40, generation);
    put_u64(&mut bytes, 48, 77_777);
    put_u64(&mut bytes, 56, 2_002_002);
    put_u64(&mut bytes, 64, 444_444);
    put_u32(&mut bytes, 72, 1);
    put_u32(&mut bytes, 76, 1);
    put_u64(&mut bytes, 80, generation);
    put_u64(&mut bytes, 96, 2);
    put_u64(&mut bytes, 104, 33_333);
    put_u32(&mut bytes, 112, 2);
    put_u32(&mut bytes, 116, 3);
    let expected = || ImageQueryBatch {
        domain,
        images: BTreeMap::from([
            (
                50_501,
                ImageIdentity {
                    task_cookie: 50_501,
                    exec_id: 1_001_001,
                },
            ),
            (
                77_777,
                ImageIdentity {
                    task_cookie: 77_777,
                    exec_id: 2_002_002,
                },
            ),
        ]),
    };
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(clean),
            &control,
            2,
            domain,
            generation,
            &requested,
            &bytes
        ),
        Ok(expected()),
        "recorded clean completion parses to the exact batch"
    );
    // The exact lower accept boundary parses to the same batch,
    // and one visit below it refuses before parsing. The
    // far-from-boundary clean case above cannot distinguish
    // `< pins + 1` from `< pins` or `< pins + 2`.
    let boundary = QueryControl {
        emitted: 2,
        visits: 3,
        ..recorded(0)
    };
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(boundary),
            &control,
            2,
            domain,
            generation,
            &requested,
            &bytes
        ),
        Ok(expected()),
        "visits == pins + 1 is the exact accept boundary"
    );
    let under = QueryControl {
        emitted: 2,
        visits: 2,
        ..recorded(0)
    };
    assert_eq!(
        finish_recorded_query(
            Ok::<QueryControl, u32>(under),
            &control,
            2,
            domain,
            generation,
            &requested,
            &bytes
        ),
        Err(Stream),
        "visits == pins refuses before parsing"
    );
}

/// The session audit's raised verdict: true and false both
/// forward exactly; any audit error refuses Coverage.
#[test]
fn audit_raised_value_forwards_the_audit_verdict() {
    assert_eq!(audit_raised_value(Ok::<bool, u32>(true)), Ok(true));
    assert_eq!(audit_raised_value(Ok::<bool, u32>(false)), Ok(false));
    assert_eq!(
        audit_raised_value(Err::<bool, u32>(424_242)),
        Err(ImageQueryRefusal::Coverage)
    );
}

/// The retained owner's domain: each owner forwards its own
/// minted domain; no owner forwards None.
#[test]
fn image_query_domain_forwards_the_owner_domain() {
    let first_domain = NativeDomainId::mint();
    let second_domain = NativeDomainId::mint();
    let first = ImageQueryOwner {
        domain: first_domain,
        generation: 111_111,
        pidfd_selector: true,
    };
    let second = ImageQueryOwner {
        domain: second_domain,
        generation: 222_222,
        pidfd_selector: false,
    };
    assert_eq!(image_query_domain(Some(&first)), Some(first_domain));
    assert_eq!(image_query_domain(Some(&second)), Some(second_domain));
    assert_eq!(image_query_domain(None), None);
}

/// The injected-now deadline comparison: open strictly before
/// the deadline, closed at and after it. The live wrapper
/// forwards through this predicate (pinned above), so the
/// equality case kills the `>=`→`>` mutant class here.
#[test]
fn deadline_open_at_decision_boundary() {
    use ImageQueryRefusal::Deadline;
    let base = Instant::now();
    assert!(deadline_open_at(base, base + Duration::from_secs(1)));
    assert!(!deadline_open_at(base, base));
    assert!(!deadline_open_at(base + Duration::from_secs(1), base));
    assert_eq!(check_deadline(base), Err(Deadline));
    assert_eq!(
        check_deadline(base + Duration::from_secs(3600)),
        Ok(()),
        "a far-future deadline is open"
    );
}

/// The one-shot continuity discard: true and false both succeed
/// as `()`, and refusals forward exactly (never swallowed).
#[test]
fn one_shot_continuity_discards_only_the_flag() {
    use ImageQueryRefusal::*;
    assert_eq!(one_shot_continuity(Ok(true)), Ok(()));
    assert_eq!(one_shot_continuity(Ok(false)), Ok(()));
    assert_eq!(one_shot_continuity(Err(Custody)), Err(Custody));
    assert_eq!(one_shot_continuity(Err(Deadline)), Err(Deadline));
}

/// The one-shot batch discard: each distinct batch forwards
/// exactly whether its raised flag is true or false, and
/// refusals forward exactly.
#[test]
fn one_shot_batch_discards_only_the_flag() {
    use ImageQueryRefusal::*;
    let domain_a = NativeDomainId::mint();
    let domain_b = NativeDomainId::mint();
    let make_a = || ImageQueryBatch {
        domain: domain_a,
        images: BTreeMap::from([(
            111_111,
            ImageIdentity {
                task_cookie: 111_111,
                exec_id: 1_000_001,
            },
        )]),
    };
    let make_b = || ImageQueryBatch {
        domain: domain_b,
        images: BTreeMap::from([(
            222_222,
            ImageIdentity {
                task_cookie: 222_222,
                exec_id: 2_000_002,
            },
        )]),
    };
    assert_eq!(one_shot_batch(Ok((make_a(), true))), Ok(make_a()));
    assert_eq!(one_shot_batch(Ok((make_b(), false))), Ok(make_b()));
    assert_eq!(one_shot_batch(Err(Stream)), Err(Stream));
    assert_eq!(one_shot_batch(Err(Deadline)), Err(Deadline));
}

/// The stepped-audit gate: with hooks wanted the step runs once
/// and its exact verdict forwards; without hooks the step never
/// runs and the verdict is Failed.
#[test]
fn audit_step_forward_gates_the_native_read() {
    use crate::semantic_capture::HealthStep;
    use std::cell::Cell;
    let calls = Cell::new(0u32);
    let read = audit_step_forward(true, || {
        calls.set(calls.get() + 1);
        HealthStep::Read {
            fault: 111_111,
            sticky: 222_222,
        }
    });
    assert_eq!(
        read,
        HealthStep::Read {
            fault: 111_111,
            sticky: 222_222
        }
    );
    assert_eq!(calls.get(), 1);
    let refused = audit_step_forward(false, || {
        calls.set(99);
        HealthStep::More
    });
    assert_eq!(refused, HealthStep::Failed);
    assert_eq!(calls.get(), 1, "the gated step never ran");
    assert_eq!(
        audit_step_forward(true, || HealthStep::Moved),
        HealthStep::Moved
    );
}

/// Miss totals forward exactly, in order.
#[test]
fn miss_totals_forward_preserves_both_counts() {
    assert_eq!(
        miss_totals_forward(|| (111_111, 222_222)),
        (111_111, 222_222)
    );
    assert_eq!(miss_totals_forward(|| (0, 1)), (0, 1));
}

/// The Session absence-envelope inputs: watched keys, target
/// copy and the checked side sum reach the envelope unchanged;
/// a missing watched file or an overflowing side sum is None.
#[test]
fn session_absence_storage_forwards_its_inputs() {
    assert_eq!(
        session_absence_storage(Some(17), [101usize, 202, 303].into_iter(), 12_345),
        absence_query_storage_bytes(17, 12_345, 606)
    );
    assert_eq!(
        session_absence_storage(Some(17), [].into_iter(), 12_345),
        absence_query_storage_bytes(17, 12_345, 0)
    );
    assert_eq!(
        session_absence_storage(None, [101usize].into_iter(), 12_345),
        None
    );
    assert_eq!(
        session_absence_storage(Some(17), [usize::MAX, 1].into_iter(), 12_345),
        None,
        "an overflowing side sum refuses, never saturates"
    );
}

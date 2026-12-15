//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs
//! Forwarding-seam tests: the recorded terminal completion, the
//! session audit/domain forwarders and the exact deadline budget.
use super::*;
use std::time::Duration;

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
    // The live wrapper delegating to the injected core still
    // budgets the full window over its clock sample.
    let budgeted = conservative_deadline_with(future, true, Some(1_000_000)).unwrap();
    assert!(budgeted >= 1_000_000 + 55_000_000_000);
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
        Ok(ImageQueryBatch {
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
        }),
        "recorded clean completion parses to the exact batch"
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

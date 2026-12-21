//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/pid_continuity.rs

use super::*;
use p11scope_ebpf_common::ThreadOwnerControl;
#[test]
fn pid_continuity_checked_owner_health_uses_gauge_and_sticky_faults() {
    let tap = PidLifecycleTap::test_for(1, DiscoveryDomain::test_standin(7));
    let mut health = OwnerHealth::default();
    let mut owner = ThreadOwnerControl {
        limit: 17,
        outstanding: 9,
        ..Default::default()
    };
    assert_eq!(
        health.check(Ok(owner), Ok(4), 17, &tap),
        Ok(4),
        "healthy exact prepared map control grants a checked baseline"
    );
    owner.outstanding = 3;
    assert_eq!(
        health.check(Ok(owner), Ok(4), 17, &tap),
        Ok(4),
        "outstanding is a decreasing gauge"
    );
    let initial = tap.facts().unwrap().fault_serial;
    owner.admission_failures = 1;
    assert!(health.check(Ok(owner), Ok(4), 17, &tap).is_ok());
    assert!(
        tap.facts().unwrap().fault_serial > initial,
        "new cumulative uncertainty invalidates old generations"
    );
    let before = tap.facts().unwrap().fault_serial;
    assert!(
        health
            .check(Err(PidContinuityRefusal::Unavailable), Ok(4), 17, &tap)
            .is_err()
    );
    assert!(
        tap.facts().unwrap().fault_serial > before,
        "an unreadable interval cannot disappear after recovery"
    );
    let unknown_interval = tap.facts().unwrap().fault_serial;
    assert_eq!(health.check(Ok(owner), Ok(4), 17, &tap), Ok(4));
    assert_eq!(
        tap.facts().unwrap().fault_serial,
        unknown_interval,
        "readability recovery retains the fault that invalidated old generations"
    );
    assert_eq!(
        health.check(
            Ok(p11scope_ebpf_common::ThreadOwnerControl {
                admission_failures: 0,
                ..owner
            }),
            Ok(4),
            17,
            &tap
        ),
        Err(PidContinuityRefusal::Fault),
        "cumulative counters may not decline like the outstanding gauge"
    );
    assert!(health.check(Ok(owner), Ok(3), 17, &tap).is_err());
    let before_loss = tap.facts().unwrap().fault_serial;
    assert_eq!(health.check(Ok(owner), Ok(5), 17, &tap), Ok(5));
    assert!(
        tap.facts().unwrap().fault_serial > before_loss,
        "fresh transport loss faults the old generation while allowing a later checked recovery baseline"
    );
    owner.poison = 1;
    assert!(health.check(Ok(owner), Ok(4), 17, &tap).is_err());
    owner.poison = 0;
    assert!(
        health.check(Ok(owner), Ok(4), 17, &tap).is_err(),
        "poison is terminal for the frozen maps"
    );
    for bad in [
        ThreadOwnerControl { limit: 16, ..owner },
        ThreadOwnerControl {
            outstanding: 18,
            ..owner
        },
        ThreadOwnerControl {
            abandoned_discovery: u64::MAX,
            ..owner
        },
    ] {
        let mut health = OwnerHealth::default();
        assert!(health.check(Ok(bad), Ok(4), 17, &tap).is_err());
    }
}

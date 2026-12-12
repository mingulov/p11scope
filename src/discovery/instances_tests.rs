//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Router and scan-protocol regressions for Task 3 Stage A.

use super::*;
use p11scope_ebpf_common::InstanceStamp;
use p11scope_ebpf_common::instance::{
    STAMP_LOCAL_FAULT, STAMP_NO_FILE, STAMP_NO_TASK, STAMP_OVERFLOW, STAMP_SHARED_MM, STAMP_VALID,
};

fn domain() -> NativeDomainId {
    static DOMAIN: std::sync::OnceLock<NativeDomainId> = std::sync::OnceLock::new();
    *DOMAIN.get_or_init(NativeDomainId::mint)
}

fn image(task_cookie: u64, exec_id: u64) -> ImageIdentity {
    ImageIdentity {
        task_cookie,
        exec_id,
    }
}

const COOKIE: u64 = 0x51;
const FILE: u32 = 3;
const BASE_A: u64 = 0x7f00_0000_0000;
const BASE_B: u64 = 0x7f10_0000_0000;
const TEXT: u64 = 0x2000;

/// One shared-object load: r-- at offset 0, r-x text at 0x1000, rw data.
fn load(base: u64) -> Vec<MapRange> {
    vec![
        MapRange::new(base, base + 0x1000, 0, false),
        MapRange::new(base + 0x1000, base + 0x3000, 0x1000, true),
        MapRange::new(base + 0x3000, base + 0x4000, 0x3000, false),
    ]
}

fn reading(local: u64, global: u64, fault: u64) -> EpochReading {
    EpochReading {
        cookie: COOKIE,
        local,
        record_flags: 0,
        global,
        fault,
        sticky: 0,
    }
}

fn observation(local: u64, global: u64, fault: u64, ranges: Vec<MapRange>) -> StableObservation {
    StableObservation {
        file_slot: FILE,
        reading: reading(local, global, fault),
        ranges,
        // Acquired at fence 0 (no audit yet); post-audit acceptances use
        // `fresh` to stamp the router's current fence instead.
        fence: 0,
    }
}

/// A scan acquired now: stamps the router's current publication fence, as
/// the capture loop does before scanning. Pre-reset cached scans keep
/// their old stamp and observe as `StaleEra`.
fn fresh(router: &InstanceRouter, mut observation: StableObservation) -> StableObservation {
    observation.fence = router.fence();
    observation
}

fn stamp(local: u32, global: u32, fault: u32) -> InstanceStamp {
    InstanceStamp {
        epoch: local,
        global,
        fault,
        file_slot_plus1: (FILE + 1) as u16,
        flags: STAMP_VALID,
    }
}

fn call(token: u64, stamp: InstanceStamp, ip: u64) -> CallFacts {
    CallFacts {
        token,
        domain: domain(),
        image: image(COOKIE, 0),
        entry: stamp,
        ret: stamp,
        ip: EntryIp::new(ip),
        attached_offset: Some(ip & 0xfff | TEXT),
    }
}

/// The IP of the attached endpoint (file offset TEXT) in the load at `base`.
fn ip_in(base: u64) -> u64 {
    base + TEXT
}

fn router() -> InstanceRouter {
    InstanceRouter::new(domain(), RouterLimits::default())
}

fn observation_for(cookie: u64, local: u64, ranges: Vec<MapRange>) -> StableObservation {
    observation_for_epochs(cookie, local, 0, ranges)
}

fn observation_for_epochs(
    cookie: u64,
    local: u64,
    global: u64,
    ranges: Vec<MapRange>,
) -> StableObservation {
    observation_at(cookie, FILE, local, global, ranges)
}

fn observation_at(
    cookie: u64,
    file: u32,
    local: u64,
    global: u64,
    ranges: Vec<MapRange>,
) -> StableObservation {
    StableObservation {
        file_slot: file,
        reading: EpochReading {
            cookie,
            local,
            record_flags: 0,
            global,
            fault: 0,
            sticky: 0,
        },
        ranges,
        fence: 0,
    }
}

fn call_for(token: u64, cookie: u64, stamp: InstanceStamp, ip: u64) -> CallFacts {
    CallFacts {
        token,
        domain: domain(),
        image: image(cookie, 0),
        entry: stamp,
        ret: stamp,
        ip: EntryIp::new(ip),
        attached_offset: Some(ip & 0xfff | TEXT),
    }
}

fn joined(route: Route) -> InstanceId {
    match route {
        Route::Joined(id) => id,
        other => panic!("expected a join, got {other:?}"),
    }
}

/// These tests use the production proof consumer and the owning scan protocol,
/// unlike the legacy scalar epoch fixtures below. The I/O script supplies
/// stable reads; identity, range, epoch and original-fence checks remain real.
mod full_image {
    use super::*;
    use crate::attach::image_query::{CompleteEpochs, ImageScanProof, acquire_test_scan};

    fn seal(
        owner: NativeDomainId,
        identity: ImageIdentity,
        local: u64,
        fault: u64,
        fence: u64,
    ) -> ImageScanProof {
        acquire_test_scan(
            owner,
            identity,
            FILE,
            CompleteEpochs {
                local,
                global: 0,
                fault,
                sticky: 0,
                record_flags: 0,
            },
            load(BASE_A),
            fence,
        )
        .expect("nonempty stable acquisition")
    }

    fn facts(
        token: u64,
        owner: NativeDomainId,
        identity: ImageIdentity,
        local: u32,
        fault: u32,
    ) -> CallFacts {
        CallFacts {
            token,
            domain: owner,
            image: identity,
            entry: stamp(local, 0, fault),
            ret: stamp(local, 0, fault),
            ip: EntryIp::new(ip_in(BASE_A)),
            attached_offset: Some(TEXT),
        }
    }

    #[test]
    fn stable_full_image_seal_joins_nonempty_supported_load() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, 0)).0,
            ObserveOutcome::New
        );
        let first = joined(r.route(facts(1, domain(), identity, 1, 0)));
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, 0)).0,
            ObserveOutcome::Continued
        );
        assert_eq!(joined(r.route(facts(2, domain(), identity, 1, 0))), first);
        assert_eq!(r.instances_minted(), 1);
        assert_eq!(r.ranges_retained(), 3);
    }

    #[test]
    fn same_cookie_exec_images_never_share_instance() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 0, 0)).0,
            ObserveOutcome::New
        );
        let new_id = joined(r.route(facts(2, domain(), successor, 1, 0)));
        assert_ne!(old_id, new_id);
        assert_eq!(joined(r.route(facts(3, domain(), old, 1, 0))), old_id);
    }

    /// Wide-ticket boundaries (ADR identity-design P1.2): the ledger spans
    /// the full 262,144 budget; past-the-end still reads retired.
    #[test]
    fn retirement_ledger_covers_wide_tickets_to_the_budget_end() {
        assert_eq!(RetirementLedger::index(200_000), Some(199_999));
        assert_eq!(RetirementLedger::index(262_144), Some(262_143));
        let mut ledger = RetirementLedger::new();
        let edge = ImageKey {
            cookie: 262_144,
            exec: 3,
        };
        assert!(!ledger.retired(edge));
        ledger.retire_image(edge);
        assert!(ledger.retired(edge));
        ledger.retire_task(200_000);
        assert!(ledger.retired(ImageKey {
            cookie: 200_000,
            exec: 0
        }));
        assert_eq!(RetirementLedger::index(262_145), None);
        assert!(ledger.retired(ImageKey {
            cookie: 262_145,
            exec: 0
        }));
        assert_eq!(RetirementLedger::index(0), None);
    }

    #[test]
    fn retired_exec_allows_same_cookie_successor() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        assert_eq!(r.route(facts(2, domain(), old, 2, 0)), Route::Pending);
        assert_eq!(r.route(facts(3, domain(), successor, 2, 0)), Route::Pending);
        assert_eq!(
            r.retire_image(old),
            vec![(2, Route::Unknown(UnknownReason::Retired))],
        );
        assert_eq!(r.pending_len(), 1);
        let (outcome, resolved) = r.observe(seal(domain(), successor, 2, 0, r.fence()));
        assert_eq!(outcome, ObserveOutcome::New);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].0, 3);
        let successor_id = joined(resolved[0].1);
        assert_ne!(successor_id, old_id);
        assert_eq!(
            joined(r.route(facts(4, domain(), successor, 2, 0))),
            successor_id
        );
    }

    #[test]
    fn old_scan_after_exec_never_revives() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        let cached = seal(domain(), old, 1, 0, r.fence());
        r.retire_image(old);
        assert_eq!(r.observe(cached).0, ObserveOutcome::Retired);
        assert_eq!(
            r.route(facts(2, domain(), old, 1, 0)),
            Route::Unknown(UnknownReason::Retired)
        );
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert_ne!(joined(r.route(facts(3, domain(), successor, 1, 0))), old_id);
        assert_eq!(
            r.observe(seal(domain(), old, 1, 0, r.fence())).0,
            ObserveOutcome::Retired
        );
    }

    #[test]
    fn equal_cookie_foreign_domain_refuses() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        let own_id = joined(r.route(facts(1, domain(), identity, 1, 0)));
        let before = (
            r.instances_minted(),
            r.ranges_retained(),
            r.pending_len(),
            r.counters().joined,
        );
        let foreign = NativeDomainId::mint();
        assert_ne!(foreign, domain());
        assert_eq!(
            r.route(facts(2, foreign, identity, 1, 0)),
            Route::Unknown(UnknownReason::ForeignDomain)
        );
        assert_eq!(
            (
                r.instances_minted(),
                r.ranges_retained(),
                r.pending_len(),
                r.counters().joined
            ),
            before
        );
        assert_eq!(joined(r.route(facts(3, domain(), identity, 1, 0))), own_id);
    }

    #[test]
    fn out_of_range_file_stamp_refuses_before_pending_capacity() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        let own_id = joined(r.route(facts(1, domain(), identity, 1, 0)));
        let mut invalid = facts(2, domain(), identity, 1, 0);
        invalid.entry.file_slot_plus1 = (instance::FILE_SLOTS + 1) as u16;
        invalid.ret = invalid.entry;
        assert_eq!(r.route(invalid), Route::Unknown(UnknownReason::NoFile));
        assert_eq!(r.pending_len(), 0);
        assert_eq!(r.instances_minted(), 1);
        assert_eq!(joined(r.route(facts(3, domain(), identity, 1, 0))), own_id);
    }

    #[test]
    fn foreign_domain_seal_never_resolves_pending() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(r.route(facts(1, domain(), identity, 1, 0)), Route::Pending);
        let foreign = NativeDomainId::mint();
        let before = r.counters();
        assert_eq!(
            r.observe(seal(foreign, identity, 1, 0, r.fence())),
            (ObserveOutcome::ForeignDomain, Vec::new()),
        );
        assert_eq!(r.instances_minted(), 0);
        assert_eq!(r.ranges_retained(), 0);
        assert_eq!(r.pending_len(), 1);
        assert_eq!(r.counters(), before);
        let (outcome, resolved) = r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert_eq!(outcome, ObserveOutcome::New);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].0, 1);
        assert_eq!(
            joined(r.route(facts(2, domain(), identity, 1, 0))),
            joined(resolved[0].1)
        );
    }

    #[test]
    fn retirement_eviction_cannot_reopen_ended_image() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 1,
                ..RouterLimits::default()
            },
        );
        let ended = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        let other = image(COOKIE + 1, 3);
        r.observe(seal(domain(), ended, 1, 0, 0));
        r.observe(seal(domain(), other, 1, 0, 0));
        joined(r.route(facts(1, domain(), other, 1, 0)));
        // This old seal already reads the next kernel fault. Its original
        // router fence still predates the audit and may never be restamped.
        let cached = seal(domain(), ended, 1, 1, r.fence());
        r.retire_image(ended);
        r.retire_image(image(COOKIE + 2, 1));
        r.audit(1, 0, 0);
        assert_eq!(r.observe(cached).0, ObserveOutcome::StaleEra);
        assert_eq!(
            r.observe(seal(domain(), ended, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.route(facts(2, domain(), ended, 1, 1)),
            Route::Unknown(UnknownReason::Retired)
        );
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(3, domain(), successor, 1, 1)));
        assert_eq!(
            r.observe(seal(domain(), other, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(4, domain(), other, 1, 1)));
    }

    #[test]
    fn retirement_overflow_never_poisons_an_unrelated_fresh_cookie() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 1,
                ..RouterLimits::default()
            },
        );
        let ended = image(COOKIE, 1_000_000);
        let fresh = image(COOKIE + 1, 0);
        r.observe(seal(domain(), ended, 1, 0, 0));
        joined(r.route(facts(1, domain(), ended, 1, 0)));
        r.retire_image(ended);
        r.retire_image(image(COOKIE + 2, 2));
        r.audit(1, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), ended, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.observe(seal(domain(), fresh, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(2, domain(), fresh, 1, 1)));
    }

    #[test]
    fn retirement_overflow_preserves_another_cookies_low_exec_successor() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 1,
                ..RouterLimits::default()
            },
        );
        let high = image(COOKIE, 1_000_000);
        let old = image(COOKIE + 1, 3);
        let successor = image(COOKIE + 1, 4);
        r.observe(seal(domain(), old, 1, 0, 0));
        let old_id = joined(r.route(facts(1, domain(), old, 1, 0)));
        r.retire_image(high);
        r.retire_image(old);
        r.audit(1, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), high, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.observe(seal(domain(), old, 1, 1, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.observe(seal(domain(), successor, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        assert_ne!(joined(r.route(facts(2, domain(), successor, 1, 1))), old_id);
    }

    #[test]
    fn task_retirement_keeps_never_observed_pending_until_counted_refusal() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(r.route(facts(1, domain(), identity, 1, 0)), Route::Pending);
        // The task retired before any scan admitted it: the call stays
        // pending instead of shedding as retired.
        assert_eq!(r.retire_process(COOKIE), Vec::new());
        assert_eq!(r.pending_len(), 1);
        assert!(
            !r.unknown_counts().contains_key(&UnknownReason::Retired),
            "nothing sheds at retirement: {:?}",
            r.unknown_counts()
        );
        // The retirement still marks: late observations refuse and
        // newcomers fail fast.
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::Retired)
        );
        // The kept call ends as a counted unobserved refusal, never retired.
        assert_eq!(
            r.expire_image(identity),
            vec![(1, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn task_retirement_sheds_observed_keys_and_keeps_never_observed_keys() {
        let mut r = router();
        let old = image(COOKIE, 10);
        r.observe(seal(domain(), old, 1, 0, 0));
        // Newer epochs on the observed key: pending, admitted key.
        assert_eq!(r.route(facts(1, domain(), old, 2, 0)), Route::Pending);
        // Never-observed exec of the same task: pending, unadmitted key.
        let successor = image(COOKIE, 11);
        assert_eq!(r.route(facts(2, domain(), successor, 2, 0)), Route::Pending);
        // Never-observed file of the admitted image: pending, unadmitted key.
        let mut other_file = facts(3, domain(), old, 2, 0);
        other_file.entry.file_slot_plus1 = (FILE + 2) as u16;
        other_file.ret = other_file.entry;
        assert_eq!(r.route(other_file), Route::Pending);
        // Only the admitted key's pending sheds as retired.
        assert_eq!(
            r.retire_process(COOKIE),
            vec![(1, Route::Unknown(UnknownReason::Retired))]
        );
        assert_eq!(r.pending_len(), 2);
        // The kept calls end as counted unobserved refusals.
        assert_eq!(
            r.expire_image(successor),
            vec![(2, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(
            r.expire_image(old),
            vec![(3, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn image_retirement_keeps_never_observed_pending_but_still_marks() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(r.route(facts(1, domain(), identity, 1, 0)), Route::Pending);
        // No observation exists: the pending call stays instead of shedding.
        assert_eq!(r.retire_image(identity), Vec::new());
        assert_eq!(r.pending_len(), 1);
        // The retirement still marks: the image can never be admitted late.
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Retired
        );
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::Retired)
        );
        // The kept call ends as a counted unobserved refusal.
        assert_eq!(
            r.expire_image(identity),
            vec![(1, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn image_retirement_sheds_observed_key_pending_and_keeps_never_observed_file() {
        let mut r = router();
        let old = image(COOKIE, 10);
        r.observe(seal(domain(), old, 1, 0, 0));
        assert_eq!(r.route(facts(1, domain(), old, 2, 0)), Route::Pending);
        let mut other_file = facts(2, domain(), old, 2, 0);
        other_file.entry.file_slot_plus1 = (FILE + 2) as u16;
        other_file.ret = other_file.entry;
        assert_eq!(r.route(other_file), Route::Pending);
        assert_eq!(
            r.retire_image(old),
            vec![(1, Route::Unknown(UnknownReason::Retired))]
        );
        assert_eq!(r.pending_len(), 1);
        assert_eq!(
            r.expire_image(old),
            vec![(2, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn pending_expiry_and_retirement_are_image_scoped() {
        let mut r = router();
        let old = image(COOKIE, 10);
        let successor = image(COOKIE, 11);
        let other = image(COOKIE + 1, 2);
        for (token, identity) in [(1, old), (2, successor), (3, other)] {
            assert_eq!(
                r.route(facts(token, domain(), identity, 1, 0)),
                Route::Pending
            );
        }
        assert_eq!(
            r.expire_image(old),
            vec![(1, Route::Unknown(UnknownReason::Unobserved))]
        );
        assert!(r.expire_image(old).is_empty());
        assert_eq!(r.pending_len(), 2);
        let (_, successor_calls) = r.observe(seal(domain(), successor, 1, 0, 0));
        assert_eq!(successor_calls.len(), 1);
        assert_eq!(successor_calls[0].0, 2);
        joined(successor_calls[0].1);
        let (_, other_calls) = r.observe(seal(domain(), other, 1, 0, 0));
        assert_eq!(other_calls.len(), 1);
        assert_eq!(other_calls[0].0, 3);
        joined(other_calls[0].1);
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn sealed_original_fence_cannot_be_restamped() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        joined(r.route(facts(1, domain(), identity, 1, 0)));
        let cached = seal(domain(), identity, 1, 1, r.fence());
        r.audit(1, 0, 0);
        assert_eq!(r.fence(), 1);
        assert_eq!(r.observe(cached).0, ObserveOutcome::StaleEra);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 1, r.fence())).0,
            ObserveOutcome::New
        );
        joined(r.route(facts(2, domain(), identity, 1, 1)));
    }

    #[test]
    fn exhausted_fence_never_reuses_zero_authority() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        joined(r.route(facts(1, domain(), identity, 1, 0)));
        let cached_zero = seal(domain(), identity, 1, 1, 0);
        r.fence = u64::MAX;
        r.audit(1, 0, 0);
        assert_eq!(
            r.fence(),
            u64::MAX,
            "exhaustion must not wrap the retained authority"
        );
        assert_eq!(r.observe(cached_zero).0, ObserveOutcome::StaleEra);
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 1)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
    }

    #[test]
    fn fault_outside_stamp_width_permanently_refuses() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.observe(seal(domain(), identity, 1, 0, 0));
        joined(r.route(facts(1, domain(), identity, 1, 0)));
        r.audit(u64::from(u32::MAX) + 1, 0, 0);
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
        r.audit(0, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::StaleEra
        );
        assert_eq!(
            r.route(facts(3, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
    }

    #[test]
    fn decreasing_fault_never_reopens_a_completed_era() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.audit(1, 0, 0);
        r.observe(seal(domain(), identity, 1, 1, r.fence()));
        joined(r.route(facts(1, domain(), identity, 1, 1)));
        r.audit(0, 0, 0);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::StaleEra
        );
        assert_eq!(
            r.route(facts(2, domain(), identity, 1, 0)),
            Route::Unknown(UnknownReason::AuthorityExhausted)
        );
    }

    /// A known image whose first admitted call lands mints one birth
    /// quantum on its next observation: the setup slice sights the
    /// image but its inputs refuse admission, so without this the run
    /// slices (admitted) observe Known forever and no birth installs.
    #[test]
    fn first_admitted_observation_mints_once() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued
        );
        r.mark_admitted(identity, FILE);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::AdmittedFirst,
            "first observation after admission mints"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued,
            "the admitted mint happens once"
        );
    }

    /// The retry offers only in the quantum of the key's first routed
    /// call, whichever of that call and the key's observation comes
    /// first in it. Call-less observations offer nothing but stay
    /// armed: an idle offer could never match an input.
    #[test]
    fn birth_retry_offers_once_per_quantum_until_the_first_call() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(1)),
            "a call-less sighting offers nothing"
        );
        assert!(
            r.birth_retry_armed(identity, FILE),
            "a call-less sighting stays armed"
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(1)),
            "no offer in the same quantum either"
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(2)),
            "a quiet later quantum offers nothing"
        );
        assert!(
            r.birth_retry_armed(identity, FILE),
            "quiet quanta keep the retry armed"
        );
        // Call first, then the observation, in quantum 3: one offer, then over.
        r.note_routed_call(identity, FILE, Some(Q::scripted(3)));
        assert!(r.birth_retry_armed(identity, FILE));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(3)),
            "the first call's quantum"
        );
        assert!(!r.birth_retry_armed(identity, FILE), "the retry ends");
        assert!(!r.note_birth_offer(identity, FILE, Q::scripted(4)));

        // Observation first, then the call, in one quantum: the
        // observation waits, the call's quantum offers.
        let other = image(COOKIE + 2, 10);
        r.observe(seal(domain(), other, 1, 0, r.fence()));
        assert!(!r.note_birth_offer(other, FILE, Q::scripted(5)));
        assert!(r.birth_retry_armed(other, FILE));
        r.note_routed_call(other, FILE, Some(Q::scripted(5)));
        assert!(r.birth_retry_armed(other, FILE));
        assert!(
            r.note_birth_offer(other, FILE, Q::scripted(5)),
            "the call's quantum offers after the wait"
        );
        assert!(!r.birth_retry_armed(other, FILE));

        // A first call with no later observation in its quantum: the
        // next quantum is past its first record, so no offer.
        let late = image(COOKIE + 3, 10);
        r.observe(seal(domain(), late, 1, 0, r.fence()));
        assert!(!r.note_birth_offer(late, FILE, Q::scripted(6)));
        r.note_routed_call(late, FILE, Some(Q::scripted(7)));
        assert!(!r.note_birth_offer(late, FILE, Q::scripted(8)));
        assert!(!r.birth_retry_armed(late, FILE));

        // A call outside any collected quantum ends the retry.
        let bare = image(COOKIE + 4, 10);
        r.observe(seal(domain(), bare, 1, 0, r.fence()));
        r.note_routed_call(bare, FILE, None);
        assert!(!r.birth_retry_armed(bare, FILE));
    }

    /// A voided image re-arms its birth retry for a reseed: after the
    /// first birth consumed the retry, re-arming waits for the
    /// reseed's first call and offers one more birth in its quantum;
    /// unknown and retired images re-arm nothing.
    #[test]
    fn reseed_rearms_birth_retry_for_observed_images_only() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        r.end_birth_retry(identity, FILE);
        assert!(!r.birth_retry_armed(identity, FILE));
        assert_eq!(r.rearm_image_for_reseed(identity), 1);
        assert!(r.birth_retry_armed(identity, FILE));
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(99)),
            "the re-armed retry waits for the reseed call"
        );
        assert!(r.birth_retry_armed(identity, FILE));
        r.note_routed_call(identity, FILE, Some(Q::scripted(100)));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(100)),
            "the reseed call's quantum offers one more birth"
        );
        // A live retry restarts fresh under a reseed: the dead
        // incarnation's waiting call never spends the new one's offer.
        let waiting = image(COOKIE + 9, 10);
        assert_eq!(
            r.observe(seal(domain(), waiting, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        r.note_routed_call(waiting, FILE, Some(Q::scripted(101)));
        assert_eq!(r.rearm_image_for_reseed(waiting), 1);
        assert!(
            !r.note_birth_offer(waiting, FILE, Q::scripted(101)),
            "the reseed drops the dead incarnation's waiting call"
        );
        assert!(r.birth_retry_armed(waiting, FILE));
        r.note_routed_call(waiting, FILE, Some(Q::scripted(102)));
        assert!(
            r.note_birth_offer(waiting, FILE, Q::scripted(102)),
            "the reseeded key offers with its own new call"
        );
        assert_eq!(
            r.rearm_image_for_reseed(image(0x99, 0)),
            0,
            "an unknown image re-arms nothing"
        );
        r.retire_image(identity);
        assert_eq!(
            r.rearm_image_for_reseed(identity),
            0,
            "a retired image re-arms nothing"
        );
    }

    /// A key sighted `New` keeps its birth armed across quiet passes
    /// and across admission, so the pass holding its first call can
    /// still birth it; the outcome itself stays `Continued`. Only the
    /// offer consumes the retry; retirement ends it.
    #[test]
    fn sighted_key_stays_armed_across_admission_until_its_offer() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert!(!r.birth_retry_armed(identity, FILE), "unseen key");
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        for pass in 0..3 {
            assert!(r.birth_retry_armed(identity, FILE), "quiet pass {pass}");
            assert_eq!(
                r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
                ObserveOutcome::Continued
            );
        }
        assert!(!r.birth_retry_armed(identity, 7), "another file is unarmed");
        r.mark_admitted(identity, FILE);
        assert!(
            r.birth_retry_armed(identity, FILE),
            "admission keeps the retry for its offer"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::AdmittedFirst,
            "the admitted mark keeps its existing one-shot path"
        );
        assert!(
            r.birth_retry_armed(identity, FILE),
            "the admitted mint does not consume the retry"
        );
        r.note_routed_call(identity, FILE, Some(Q::scripted(9)));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(9)),
            "the first call's quantum offers"
        );
        assert!(!r.birth_retry_armed(identity, FILE), "the offer ends it");

        let other = image(COOKIE + 1, 10);
        assert_eq!(
            r.observe(seal(domain(), other, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(r.birth_retry_armed(other, FILE));
        r.retire_image(other);
        assert!(
            !r.birth_retry_armed(other, FILE),
            "retirement ends the retry"
        );
    }

    /// A remint is a new incarnation: a call the dead incarnation
    /// routed cannot spend the new one's offer (its stale quantum
    /// ends the kept retry), and the new incarnation's own call
    /// pre-arms fresh and offers.
    #[test]
    fn remint_rearms_a_fresh_birth_retry() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(!r.note_birth_offer(identity, FILE, Q::scripted(1)));
        // The old incarnation routes a call in a quantum that did not
        // observe it: its retry keeps that quantum as the first call.
        r.note_routed_call(identity, FILE, Some(Q::scripted(2)));
        assert!(r.birth_retry_armed(identity, FILE));
        assert_eq!(
            r.observe(seal(domain(), identity, 2, 0, r.fence())).0,
            ObserveOutcome::New,
            "a moved local epoch remints"
        );
        assert!(
            !r.note_birth_offer(identity, FILE, Q::scripted(3)),
            "the dead incarnation's stale quantum offers nothing"
        );
        assert!(
            !r.birth_retry_armed(identity, FILE),
            "the stale quantum ends the kept retry"
        );
        r.note_routed_call(identity, FILE, Some(Q::scripted(4)));
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(4)),
            "the new incarnation offers its own birth with its call"
        );
        assert!(!r.birth_retry_armed(identity, FILE));
    }

    /// A consumed retry birth mints: the same-quantum admission mark
    /// is cancelled, so the next observation stays Continued instead
    /// of arming a second admitted mint that the Joint drain would
    /// refuse for the now-Joint key.
    #[test]
    fn consumed_retry_birth_mints_and_cancels_same_quantum_mark() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        // Same-quantum order: the admission marks, then the retry
        // birth is consumed.
        r.mark_admitted(identity, FILE);
        r.end_birth_retry(identity, FILE);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued,
            "the consumed retry already minted: no second admitted mint"
        );
        // Later admissions stay plain continuations (at most one mint).
        r.mark_admitted(identity, FILE);
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::Continued,
            "the key stays minted"
        );
    }

    /// Eviction ends an evicted key's retry; a re-sighted key arms
    /// fresh.
    #[test]
    fn eviction_ends_the_evicted_keys_birth_retry() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: 1,
                ..RouterLimits::default()
            },
        );
        let first = image(COOKIE, 10);
        let second = image(COOKIE + 1, 10);
        r.observe(seal(domain(), first, 1, 0, r.fence()));
        r.note_routed_call(first, FILE, Some(Q::scripted(2)));
        assert!(r.birth_retry_armed(first, FILE));
        assert_eq!(
            r.observe(seal(domain(), second, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(!r.birth_retry_armed(first, FILE), "eviction ends the retry");
        assert!(r.birth_retry_armed(second, FILE));
        r.observe(seal(domain(), first, 1, 0, r.fence()));
        assert!(
            !r.note_birth_offer(first, FILE, Q::scripted(3)),
            "the re-sighted key waits for its call"
        );
        assert!(r.birth_retry_armed(first, FILE));
        r.note_routed_call(first, FILE, Some(Q::scripted(3)));
        assert!(
            r.note_birth_offer(first, FILE, Q::scripted(3)),
            "the re-sighted key offers fresh with its call"
        );
    }

    /// A `New`/`AdmittedFirst` sighting offers only with a routed
    /// call: unobserved keys, unarmed keys and armed-but-call-less
    /// keys all wait; only an armed key with a call offers.
    #[test]
    fn birth_sighting_offers_only_with_a_routed_call() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "unseen keys wait"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "a call-less sighting waits"
        );
        assert!(
            !r.birth_sighting_may_offer(identity, 7),
            "another file waits"
        );
        r.note_routed_call(identity, FILE, Some(Q::scripted(5)));
        assert!(
            r.birth_sighting_may_offer(identity, FILE),
            "the first call opens the sighting offer"
        );
        r.end_birth_retry(identity, FILE);
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "a consumed retry offers no more"
        );
        r.retire_image(identity);
        r.note_routed_call(identity, FILE, Some(Q::scripted(6)));
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "a retired key offers nothing"
        );
    }

    /// Re-offer budgets resume per pass (owner rule): three spends
    /// block the fourth until a pass repays one, full repayment
    /// restores exactly three (never credit), and repaid entries
    /// leave the map at zero.
    #[test]
    fn reoffer_budgets_resume_one_spend_per_pass() {
        let mut r = router();
        let identity = image(COOKIE, 10);
        for _ in 0..3 {
            r.observe(seal(domain(), identity, 1, 0, r.fence()));
            assert!(r.evict_for_birth_reoffer(identity, FILE));
        }
        r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert!(
            !r.evict_for_birth_reoffer(identity, FILE),
            "three spends block the fourth"
        );
        r.resume_reoffer_budgets();
        assert!(
            r.evict_for_birth_reoffer(identity, FILE),
            "one pass repays one spend"
        );
        r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert!(
            !r.evict_for_birth_reoffer(identity, FILE),
            "the repaid spend blocks again at three outstanding"
        );
        r.resume_reoffer_budgets();
        r.resume_reoffer_budgets();
        r.resume_reoffer_budgets();
        r.resume_reoffer_budgets();
        for _ in 0..3 {
            r.observe(seal(domain(), identity, 1, 0, r.fence()));
            assert!(r.evict_for_birth_reoffer(identity, FILE));
        }
        r.observe(seal(domain(), identity, 1, 0, r.fence()));
        assert!(
            !r.evict_for_birth_reoffer(identity, FILE),
            "full repayment restores exactly three, never credit"
        );
        // Repaid entries leave the map: with a two-key budget table,
        // two spent keys block a third key's first spend until a pass
        // repays them out of the table.
        let mut capped = InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: 2,
                ..RouterLimits::default()
            },
        );
        for cookie in [COOKIE + 20, COOKIE + 21] {
            let key = image(cookie, 10);
            capped.observe(seal(domain(), key, 1, 0, capped.fence()));
            assert!(capped.evict_for_birth_reoffer(key, FILE));
        }
        let third = image(COOKIE + 22, 10);
        capped.observe(seal(domain(), third, 1, 0, capped.fence()));
        assert!(
            !capped.evict_for_birth_reoffer(third, FILE),
            "two spent entries clog the two-key table"
        );
        capped.resume_reoffer_budgets();
        assert!(
            capped.evict_for_birth_reoffer(third, FILE),
            "repaid entries leave the map instead of clogging the cap"
        );
    }

    /// Ticks route before they scan, so a first call lands before the
    /// first arming scan: the call pre-arms the retry, the sighting
    /// keeps it (never resets it), and the sighting offers with the
    /// waiting call.
    #[test]
    fn routed_call_before_first_sighting_pre_arms_the_retry() {
        use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;
        let mut r = router();
        let identity = image(COOKIE, 10);
        r.note_routed_call(identity, FILE, Some(Q::scripted(7)));
        assert!(
            !r.birth_sighting_may_offer(identity, FILE),
            "an unobserved key offers nothing yet"
        );
        assert_eq!(
            r.observe(seal(domain(), identity, 1, 0, r.fence())).0,
            ObserveOutcome::New
        );
        assert!(
            r.birth_sighting_may_offer(identity, FILE),
            "the sighting keeps the pre-armed call"
        );
        assert!(
            r.note_birth_offer(identity, FILE, Q::scripted(7)),
            "the waiting call's quantum offers"
        );
        assert!(!r.birth_retry_armed(identity, FILE));
    }

    /// A transiently refused birth is re-offered by evicting the
    /// key's observation: the minted mark clears, the eviction
    /// loss names the old instance, and the next scan mints a
    /// fresh instance that can carry a new birth. The re-offer
    /// budget is bounded per key; once spent, the key keeps its
    /// observation and minted mark (the refusal stays final).
    #[test]
    fn birth_reoffer_evicts_and_remints_within_budget() {
        let mut r = router();
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::New
        );
        let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
        r.mark_admitted(image(COOKIE, 0), FILE);
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::AdmittedFirst
        );
        r.note_minted(image(COOKIE, 0), FILE);
        assert_eq!(r.admitted_mint_counts().1, 1);
        // Unknown keys are never re-offered.
        assert!(!r.evict_for_birth_reoffer(image(0x99, 0), FILE));
        assert!(r.evict_for_birth_reoffer(image(COOKIE, 0), FILE));
        assert_eq!(
            r.admitted_mint_counts().1,
            0,
            "the re-offer clears the minted mark"
        );
        let losses = r.take_observation_losses();
        assert_eq!(losses.len(), 1, "the eviction loss is disclosed");
        assert_eq!(losses[0].ids, vec![first]);
        // The eviction arms exactly one birth cooldown, consumed
        // by the first re-observation.
        assert!(r.take_birth_reoffer_cooldown(image(COOKIE, 0), FILE));
        assert!(!r.take_birth_reoffer_cooldown(image(COOKIE, 0), FILE));
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::New,
            "the next scan re-mints after the re-offer eviction"
        );
        let second = joined(r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A))));
        assert_ne!(first, second, "the re-offered key gets a fresh instance");
        // The budget is bounded: further re-offers eventually
        // refuse and then leave the observation untouched.
        let mut evictions = 1;
        while r.evict_for_birth_reoffer(image(COOKIE, 0), FILE) {
            evictions += 1;
            assert!(evictions <= 8, "the re-offer budget must be small");
            assert_eq!(
                r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
                ObserveOutcome::New
            );
        }
        let kept = joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A))));
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::Continued,
            "an exhausted budget evicts nothing"
        );
        assert_eq!(
            joined(r.route(call(4, stamp(2, 0, 0), ip_in(BASE_A)))),
            kept,
            "the retained instance survives budget exhaustion"
        );
    }

    /// Retirement frees the birth re-offer budget: `retire_image`
    /// drops its image's spent counts and cooldowns, and task
    /// retirement drops every exec of its cookie, so new keys
    /// keep re-offering instead of wedging on dead entries.
    #[test]
    fn retirement_frees_birth_reoffer_budget_for_new_keys() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: 4,
                ..RouterLimits::default()
            },
        );
        // Fill the budget table: four keys observed and re-offered once each.
        for (cookie, exec) in [(1, 0), (2, 0), (2, 1), (3, 0)] {
            let key = image(cookie, exec);
            let outcome = if exec == 0 {
                r.observe_legacy(observation_for(cookie, 2, load(BASE_A))).0
            } else {
                r.observe(seal(domain(), key, 2, 0, 0)).0
            };
            assert_eq!(outcome, ObserveOutcome::New);
            assert!(
                r.evict_for_birth_reoffer(key, FILE),
                "the first re-offer arms"
            );
        }
        let stuck = image(4, 0);
        assert_eq!(
            r.observe_legacy(observation_for(4, 2, load(BASE_A))).0,
            ObserveOutcome::New
        );
        assert!(
            !r.evict_for_birth_reoffer(stuck, FILE),
            "a full budget table refuses the new key"
        );
        assert!(
            !r.take_birth_reoffer_cooldown(stuck, FILE),
            "the refused re-offer arms no cooldown"
        );
        assert_eq!(
            r.observe_legacy(observation_for(4, 2, load(BASE_A))).0,
            ObserveOutcome::Continued,
            "the refused re-offer evicts nothing"
        );
        // Site 1: retiring the image frees exactly its key.
        r.retire_image(image(1, 0));
        assert!(
            !r.take_birth_reoffer_cooldown(image(1, 0), FILE),
            "retirement drops the dead cooldown"
        );
        assert!(
            r.evict_for_birth_reoffer(stuck, FILE),
            "the freed slot re-offers the new key"
        );
        // Site 2: retiring the task frees every exec of its cookie.
        let next = image(5, 0);
        assert_eq!(
            r.observe_legacy(observation_for(5, 2, load(BASE_A))).0,
            ObserveOutcome::New
        );
        assert!(
            !r.evict_for_birth_reoffer(next, FILE),
            "the table is full again"
        );
        r.retire_process(2);
        assert!(
            !r.take_birth_reoffer_cooldown(image(2, 0), FILE)
                && !r.take_birth_reoffer_cooldown(image(2, 1), FILE),
            "task retirement drops every exec cooldown"
        );
        assert!(
            r.evict_for_birth_reoffer(next, FILE),
            "task retirement frees the budget for the new key"
        );
        let last = image(6, 0);
        assert_eq!(
            r.observe_legacy(observation_for(6, 2, load(BASE_A))).0,
            ObserveOutcome::New
        );
        assert!(
            r.evict_for_birth_reoffer(last, FILE),
            "the second exec's slot frees too"
        );
    }
}

#[test]
fn same_epochs_under_unrelated_churn_keep_one_instance() {
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    // Unrelated churn never reaches the hooks: later scans see the same
    // epochs and ranges, so continuity holds and no new ID is minted.
    for token in 2..50 {
        assert_eq!(
            r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
            ObserveOutcome::Continued
        );
        assert_eq!(
            joined(r.route(call(token, stamp(2, 0, 0), ip_in(BASE_A)))),
            first
        );
    }
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn local_epoch_move_mints_a_new_instance_and_keeps_the_old_join() {
    // A move of the process's own (local) epoch always mints, even over
    // identical ranges: the witness attributed a mapping change to this
    // process.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(3, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(3, 0, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    // A late completion stamped at the old epochs still names the old
    // incarnation: it ran while that mapping existed.
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
}

#[test]
fn global_only_move_over_unchanged_mapping_continues() {
    // A move of only the per-file global epoch over the same merged
    // mapping continues the current instance: unattributable churn (other
    // processes' mappings, the observer's own probe) is not a reload.
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    let same = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_eq!(old, same);
    // A late completion stamped at the old epochs still joins the one
    // incarnation: it ran while that mapping existed.
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
    // A global-only move plus a new base is a real remap and mints.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_B))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_B))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
}

#[test]
fn same_address_reload_never_revives_the_old_instance() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let before = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    // dlclose (unmap: +k bumps) and dlopen at the same address (map: +m):
    // identical ranges, different epochs.
    r.observe_legacy(observation(9, 0, 0, load(BASE_A)));
    let after = joined(r.route(call(2, stamp(9, 0, 0), ip_in(BASE_A))));
    assert_ne!(before, after);
    assert!(after > before, "IDs are monotonic, never reused");
}

#[test]
fn observed_absence_breaks_continuity() {
    // A scan that proves the module unmapped breaks continuity for that
    // (image, file) key: the next scan mints even over an unchanged
    // mapping with an unchanged local epoch. Late calls stamped at the
    // old epochs still join the old ID: the break mints forward, it
    // does not rewrite history.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn proven_absence_is_keyed_by_image_and_file() {
    // The break touches only its own (image, file) key: flags recorded
    // for another file of the same image and for another image leave
    // this key's global-only continuity alone, and each flagged key
    // mints on its own global-only move.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    r.observe_legacy(observation_at(COOKIE, FILE + 1, 2, 0, load(BASE_A)));
    r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE + 1);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation_at(COOKIE, FILE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the other file's flag breaks only its own key"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(COOKIE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the other image's flag breaks only its own key"
    );
    assert_eq!(r.instances_minted(), 5);
}

#[test]
fn mapped_scan_at_unchanged_epochs_closes_the_absence_window() {
    // An absence window closes at the next successful scan: a mapped
    // scan at unchanged epochs continues (at identical stamps a mint
    // could not route calls apart), consuming the flag.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "the window closed: no pending break mints the later move"
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn absence_table_full_of_observed_keys_never_overflows() {
    // Flags record only for keys with a retained observation, so the
    // flagged keys stay a subset of the observed keys under the same
    // cap: a full table holds every observed key's flag, an absence for
    // a never-observed key records nothing, and each flagged key mints
    // through its own flag with the overflow counter at 0. Late calls
    // stamped at the old epochs still join the old ID.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    r.note_proven_absence(image(COOKIE + 2, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the unobserved absence latches nothing: the table cannot overflow"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New,
        "the reload after a recorded break mints through its flag"
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation_for_epochs(COOKIE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the second flagged key mints through its own flag too"
    );
    assert_eq!(r.counters().absence_overflows, 0);
    assert_eq!(
        r.observe_legacy(observation(2, 2, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "the consumed flags leave no latch behind: no churn"
    );
    assert_eq!(joined(r.route(call(4, stamp(2, 2, 0), ip_in(BASE_A)))), new);
}

#[test]
fn a_flagged_key_mints_with_other_flags_recorded() {
    // Several recorded flags coexist: the flagged key mints through
    // its own flag (no latch, the counter stays zero), the mint count
    // is exact, and a further advance continues.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 3,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 2, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    r.note_proven_absence(image(COOKIE + 2, 0), FILE);
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "a recorded break overflows nothing"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 4);
    assert_eq!(
        r.observe_legacy(observation(2, 2, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(4, stamp(2, 2, 0), ip_in(BASE_A)))), new);
}

#[test]
fn same_epoch_scan_consumes_only_its_own_flag() {
    // Identical stamps cannot route calls apart, so a mapped scan at
    // unchanged epochs continues even with the flag table full — and it
    // consumes that key's flag, so the next global-only advance still
    // continues while the other flagged key mints through its own flag.
    // The counter stays zero throughout: nothing overflows.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    assert_eq!(r.counters().absence_overflows, 0);
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "a same-epoch scan continues: a mint could not split identical stamps"
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued,
        "the same-epoch scan closed the window: no pending break mints"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(COOKIE + 1, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the other key's flag survived: its reload still mints"
    );
    assert_eq!(r.counters().absence_overflows, 0, "no new drop happened");
}

#[test]
fn absence_flags_clear_on_fault_era_advance_without_overflow() {
    // A fault-era advance clears observations and flags alike, and
    // post-era calls can never join pre-era lifetimes (the fault
    // reading refuses), so post-era observations mint fresh and then
    // continue with no spurious split. The counter stays zero: flags
    // for observed keys can never overflow the table.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.observe_legacy(observation_for(COOKIE + 1, 2, load(BASE_A)))
            .0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    assert_eq!(r.counters().absence_overflows, 0);
    assert!(r.audit(1, 0, 0).is_empty());
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "the era cleared the flags: {rendered}"
    );
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 1, load(BASE_A))))
            .0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 1, 1, load(BASE_A))))
            .0,
        ObserveOutcome::Continued,
        "the era cleared the flags: no spurious split"
    );
    assert_eq!(r.counters().absence_overflows, 0);
}

#[test]
fn absence_for_unobserved_key_leaves_no_flag() {
    // A proven absence for a key with no retained observation records
    // nothing: there is no continuity to break, so even past a small
    // table's capacity the overflow counter stays zero. A real break of
    // an observed key still mints, with the counter at 0.
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    r.note_proven_absence(image(COOKIE + 1, 0), FILE);
    r.note_proven_absence(image(COOKIE + 2, 0), FILE);
    r.note_proven_absence(image(COOKIE + 3, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "unobserved absences latch nothing"
    );
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "no flag was recorded: {rendered}"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New,
        "a real break of an observed key still mints"
    );
    assert_ne!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.counters().absence_overflows, 0);
}

#[test]
fn unobserved_absence_flood_never_blocks_a_real_break() {
    // 4,096 processes each prove an absence without ever observing
    // (called, unloaded before their first scan, exited unbound). None
    // of it may fill the flag table: bound app X, whose unload is
    // proven, still mints on its same-address global-only reload —
    // never continues — even after another key's advance, with the
    // overflow counter at 0.
    const Y: u64 = 0x61;
    let mut r = router();
    for n in 0..4_096 {
        r.note_proven_absence(image(0x1000 + n, 0), FILE);
    }
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the flood latches nothing"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation_for(Y, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation_for_epochs(Y, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::Continued,
        "an innocent key's advance consumes no break"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New,
        "X mints, never continues"
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.counters().absence_overflows, 0);
}

#[test]
fn coverage_fault_clears_the_absence_flag() {
    // The coverage-fault arm drops the key's observation; its absence
    // flag drops with it, keeping flagged keys a subset of the observed
    // keys. A stale flag would strand table capacity — and a later
    // break — behind a dead key.
    const B: u64 = 0xB1;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 1,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    let mut grown = load(BASE_A);
    grown.extend(load(BASE_B));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, grown)).0,
        ObserveOutcome::CoverageFault
    );
    assert_eq!(
        r.observe_legacy(observation_for(B, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(B, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the dead key holds no flag"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(B, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the live key's break still mints"
    );
}

#[test]
fn eviction_drops_the_evicted_keys_absence_flag() {
    // Capacity eviction drops the evicted key's observation; its
    // absence flag drops with it, keeping flagged keys a subset of
    // the observed keys. A stale flag would strand table capacity —
    // and a later break — behind a dead key.
    const B: u64 = 0xB2;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 1,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    r.note_proven_absence(image(COOKIE, 0), FILE);
    assert_eq!(
        r.observe_legacy(observation_for(B, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "the evicted key holds no flag: {rendered}"
    );
    r.note_proven_absence(image(B, 0), FILE);
    assert_eq!(
        r.counters().absence_overflows,
        0,
        "the dead key holds no flag"
    );
    assert_eq!(
        r.observe_legacy(observation_for_epochs(B, 2, 1, load(BASE_A)))
            .0,
        ObserveOutcome::New,
        "the live key's break still mints"
    );
}

#[test]
fn retirement_drops_the_retired_keys_absence_flags() {
    // Retirement drops the retired keys' observations; their absence
    // flags drop with them, keeping flagged keys a subset of the
    // observed keys. A stale flag would strand table capacity — and a
    // later break — behind a dead key. Both pairings are pinned: the
    // image-level sweep via `retire_image`, and the task-level sweep
    // past it via `retire_process` over a second exec line.
    const B: u64 = 0xB4;
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let proof = crate::attach::image_query::acquire_test_scan(
        domain(),
        image(B, 10),
        FILE,
        crate::attach::image_query::CompleteEpochs {
            local: 2,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        load(BASE_A),
        0,
    )
    .expect("nonempty stable acquisition");
    assert_eq!(r.observe(proof).0, ObserveOutcome::New);
    r.note_proven_absence(image(COOKIE, 0), FILE);
    r.note_proven_absence(image(B, 10), FILE);
    r.retire_image(image(COOKIE, 0));
    r.retire_process(B);
    let rendered = format!("{r:?}");
    assert!(
        rendered.contains("absent_keys: 0"),
        "retired keys hold no flags: {rendered}"
    );
}

#[test]
fn storage_null_move_breaks_global_only_continuity() {
    // Q1(b): a global-only advance observed after INSTANCE_COUNT.storage_null
    // moved mints instead of continuing: the counter proves a hook event the
    // witness could not attribute, so unchanged epochs may hide a real
    // mapping change of this process. Fail closed. Late calls stamped at
    // the old epochs still join the old ID: the mint moves forward, it
    // does not rewrite history.
    let mut r = router();
    r.note_storage_null(Some(7));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.storage_seen_for(image(COOKIE, 0), FILE),
        Some(7),
        "the first observation records its pass snapshot"
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_storage_null(Some(9));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn storage_null_unchanged_keeps_global_only_continuity() {
    // The Q1(b) control: the same global-only advance with an unchanged
    // storage_null snapshot continues the one instance.
    let mut r = router();
    r.note_storage_null(Some(7));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_storage_null(Some(7));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn storage_null_unknown_keeps_legacy_continuity() {
    // Backends that cannot read the counter (and keys first observed
    // before any snapshot) keep the legacy rule: unknown never mints.
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    // A snapshot that arrives later cannot incriminate the pre-snapshot
    // observation either: no recorded value means no proven move.
    r.note_storage_null(Some(9));
    assert_eq!(
        r.observe_legacy(observation(2, 2, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(3, stamp(2, 2, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn same_epoch_scan_refreshes_the_storage_reference() {
    // A mapped scan at unchanged epochs is an observation too: it moves
    // the key's storage reference forward, so only a LATER counter move
    // breaks continuity.
    let mut r = router();
    r.note_storage_null(Some(7));
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.note_storage_null(Some(9));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(
        r.storage_seen_for(image(COOKIE, 0), FILE),
        Some(9),
        "the same-epoch scan refreshes the key's reference"
    );
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 1);
}

#[test]
fn global_then_local_move_mints() {
    // Continuity compares against the newest observation: a global-only
    // move continues, then a local move over the identical ranges mints.
    let mut r = router();
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        r.observe_legacy(observation(3, 1, 0, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(3, stamp(3, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(4, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(
        joined(r.route(call(5, stamp(2, 1, 0), ip_in(BASE_A)))),
        old,
        "the continued observation keeps the old partitions"
    );
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn global_only_move_with_removed_range_mints() {
    // A global-only advance with a changed mapping mints: a range that
    // disappeared is an unmap, not unattributable churn.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    let mut unmapped = load(BASE_A);
    unmapped.pop();
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, unmapped)).0,
        ObserveOutcome::New
    );
    let new = joined(r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn global_only_move_with_exec_bit_flip_mints() {
    // A global-only advance with a changed mapping mints: an execute
    // permission flip is a repermission, not unattributable churn. The
    // flipped text range admits no join, so the mint is pinned by the
    // outcome and the minted count; the old incarnation keeps joining.
    // (A write-bit-only protection change carries no executable bit and
    // continues by design: MapRange compares the executable flag only.)
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    let mut repermissioned = load(BASE_A);
    repermissioned[1] = MapRange::new(BASE_A + 0x1000, BASE_A + 0x3000, 0x1000, false);
    assert_eq!(
        r.observe_legacy(observation(2, 1, 0, repermissioned)).0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.route(call(2, stamp(2, 1, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::NotExecutable)
    );
    assert_eq!(joined(r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A)))), old);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn dlmopen_siblings_route_to_separate_instances() {
    let mut r = router();
    let mut both = load(BASE_A);
    both.extend(load(BASE_B));
    r.observe_legacy(observation(4, 0, 0, both));
    let a = joined(r.route(call(1, stamp(4, 0, 0), ip_in(BASE_A))));
    let b = joined(r.route(call(2, stamp(4, 0, 0), ip_in(BASE_B))));
    assert_ne!(a, b);
    assert_eq!(joined(r.route(call(3, stamp(4, 0, 0), ip_in(BASE_A)))), a);
    assert_eq!(r.instances_minted(), 2);
}

#[test]
fn every_refusal_flag_and_straddle_is_unknown() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let cases = [
        (STAMP_SHARED_MM, UnknownReason::SharedMm),
        (STAMP_OVERFLOW, UnknownReason::Overflow),
        (STAMP_LOCAL_FAULT, UnknownReason::LocalFault),
        (STAMP_NO_FILE, UnknownReason::NoFile),
        (STAMP_NO_TASK, UnknownReason::Unstamped),
    ];
    for (flag, reason) in cases {
        let mut flagged = stamp(2, 0, 0);
        flagged.flags |= flag;
        assert_eq!(
            r.route(call(1, flagged, ip_in(BASE_A))),
            Route::Unknown(reason)
        );
    }
    let unstamped = InstanceStamp::default();
    assert_eq!(
        r.route(call(2, unstamped, ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Unstamped)
    );
    let mut straddle = call(3, stamp(2, 0, 0), ip_in(BASE_A));
    straddle.ret = stamp(3, 0, 0);
    assert_eq!(r.route(straddle), Route::Unknown(UnknownReason::Straddle));
}

#[test]
fn unknown_reasons_follow_documented_precedence() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    // A refusal flag on the return stamp only surfaces as Straddle: entry
    // flags gate the flag reasons, and the halves differ.
    let mut ret_only = call(1, stamp(2, 0, 0), ip_in(BASE_A));
    ret_only.ret.flags |= STAMP_SHARED_MM;
    assert_eq!(r.route(ret_only), Route::Unknown(UnknownReason::Straddle));
    // Per-call facts beat the ambient era: a flagged call from a stale era
    // reports its flag.
    let mut flagged = stamp(2, 0, 9);
    flagged.flags |= STAMP_OVERFLOW;
    assert_eq!(
        r.route(call(2, flagged, ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Overflow)
    );
    // The ambient era beats process state: a stale-era call from a retired
    // process reports FaultEra.
    r.retire_process(COOKIE);
    assert_eq!(
        r.route(call(3, stamp(2, 0, 9), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::FaultEra)
    );
}

#[test]
fn representable_epochs_compare_without_a_wrapping_window() {
    let mut r = router();
    r.observe_legacy(observation(0x8000_0001, 0, 0, load(BASE_A)));
    // More than 2^31 behind is still older: complete representable epochs
    // compare directly, without truncation or a wrapping-window ambiguity.
    assert_eq!(
        r.route(call(1, stamp(0, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Unobserved)
    );
    assert_eq!(r.pending_len(), 0);
    // Just behind the newest observation: older, unobservable, unknown.
    assert_eq!(
        r.route(call(2, stamp(0x8000_0000, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Unobserved)
    );
}

#[test]
fn offset_arithmetic_overflow_cannot_join() {
    let mut r = router();
    let mut ranges = load(BASE_A);
    ranges.push(MapRange::new(u64::MAX - 0xfff, u64::MAX, u64::MAX, true));
    r.observe_legacy(observation(2, 0, 0, ranges));
    // `ip - start + file_offset` wraps; the wrapped value must refuse.
    let ip = u64::MAX - 0x100;
    let wrapped = ip.wrapping_sub(u64::MAX - 0xfff).wrapping_add(u64::MAX);
    let mut facts = call(1, stamp(2, 0, 0), ip);
    facts.attached_offset = Some(wrapped);
    assert_eq!(
        r.route(facts),
        Route::Unknown(UnknownReason::OffsetMismatch)
    );
}

#[test]
fn capacity_refusals_leave_no_zero_counts() {
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            ranges: 6,
            ..RouterLimits::default()
        },
    );
    let mut both = load(BASE_A);
    both.extend(load(BASE_B));
    r.observe_legacy(observation(2, 0, 0, both));
    assert_eq!(
        r.observe_legacy(observation(3, 0, 0, load(BASE_A))).0,
        ObserveOutcome::RangeCapacity
    );
    assert!(
        !r.unknown_counts()
            .contains_key(&UnknownReason::RangeCapacity),
        "a refusal with no failed calls must not mint a zero count"
    );
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            instances: 1,
            ..RouterLimits::default()
        },
    );
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    r.observe_legacy(observation(3, 0, 0, load(BASE_A)));
    assert!(
        !r.unknown_counts()
            .contains_key(&UnknownReason::InstanceCapacity),
        "a failed mint must not mint a zero count before the call routes"
    );
}

#[test]
fn router_debug_redacts_cookies_and_epochs() {
    const COOKIE_BIG: u64 = 0x1234;
    const FAULT_BIG: u64 = 0xbeef;
    let mut r = router();
    assert!(r.audit(FAULT_BIG, 0, 0).is_empty());
    let mut reading = reading(2, 0, FAULT_BIG);
    reading.cookie = COOKIE_BIG;
    assert_eq!(
        r.observe_legacy(StableObservation {
            file_slot: FILE,
            reading,
            ranges: load(BASE_A),
            fence: r.fence(),
        })
        .0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.ranges_retained(),
        3,
        "redaction must cover retained state"
    );
    r.route(call_for(1, COOKIE_BIG, stamp(3, 0, 0), ip_in(BASE_A)));
    r.retire_process(COOKIE_BIG + 1);
    let rendered = format!("{r:?}");
    assert!(rendered.contains("observed_keys"), "{rendered}");
    for needle in ["0x1234", "4660", "beef", "48879", "0x1235", "4661"] {
        assert!(!rendered.contains(needle), "{rendered} leaks {needle}");
    }
}

#[test]
fn ip_must_lie_in_one_executable_partition_at_the_attached_offset() {
    let mut r = router();
    // An orphan executable range before the first load base.
    let mut ranges = vec![MapRange::new(0x1000, 0x3000, 0x1000, true)];
    ranges.extend(load(BASE_A));
    r.observe_legacy(observation(2, 0, 0, ranges));
    let s = stamp(2, 0, 0);
    assert_eq!(
        r.route(call(1, s, 0x2000)),
        Route::Unknown(UnknownReason::Unpartitionable)
    );
    assert_eq!(
        r.route(call(2, s, BASE_A + 0x9000)),
        Route::Unknown(UnknownReason::IpOutside)
    );
    let mut data = call(3, s, BASE_A + 0x3800);
    data.attached_offset = None;
    assert_eq!(r.route(data), Route::Unknown(UnknownReason::NotExecutable));
    let mut wrong = call(4, s, ip_in(BASE_A));
    wrong.attached_offset = Some(TEXT + 0x10);
    assert_eq!(
        r.route(wrong),
        Route::Unknown(UnknownReason::OffsetMismatch)
    );
    // An unknown attached offset cannot be matched: it never joins.
    let mut unknown_offset = call(6, s, ip_in(BASE_A));
    unknown_offset.attached_offset = None;
    assert_eq!(
        r.route(unknown_offset),
        Route::Unknown(UnknownReason::OffsetMismatch)
    );
    joined(r.route(call(5, s, ip_in(BASE_A))));
}

#[test]
fn a_range_appearing_at_unchanged_epochs_is_a_sticky_coverage_fault() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let mut grown = load(BASE_A);
    grown.extend(load(BASE_B));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, grown)).0,
        ObserveOutcome::CoverageFault
    );
    assert_eq!(
        r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    // Sticky: even a later, moved epoch does not re-enable this (P, F).
    assert_eq!(
        r.observe_legacy(observation(5, 0, 0, load(BASE_A))).0,
        ObserveOutcome::CoverageFault
    );
    assert_eq!(
        r.route(call(2, stamp(5, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::CoverageFault)
    );
}

#[test]
fn a_range_disappearing_at_unchanged_epochs_keeps_its_instance_for_late_calls() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let id = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    // Teardown (exec/exit) removes ranges without a bump.
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, Vec::new())).0,
        ObserveOutcome::Continued
    );
    assert_eq!(joined(r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A)))), id);
}

#[test]
fn pending_calls_resolve_on_observation_or_become_unobserved() {
    let mut r = router();
    assert_eq!(
        r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    assert_eq!(
        r.route(call(2, stamp(3, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    let (_, resolved) = r.observe_legacy(observation(3, 0, 0, load(BASE_A)));
    // Epoch 3 joins; epoch 2 can never be observed any more.
    assert_eq!(resolved.len(), 2);
    let by_token: BTreeMap<_, _> = resolved.into_iter().collect();
    assert_eq!(by_token[&1], Route::Unknown(UnknownReason::Unobserved));
    assert!(matches!(by_token[&2], Route::Joined(_)));
    assert_eq!(r.pending_len(), 0);
    // A stamp newer than every observation waits for the next scan.
    assert_eq!(
        r.route(call(3, stamp(4, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    assert_eq!(
        r.expire_pending(COOKIE),
        vec![(3, Route::Unknown(UnknownReason::Unobserved))]
    );
}

#[test]
fn pending_ceiling_refuses_at_n_plus_one() {
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            pending: 3,
            ..RouterLimits::default()
        },
    );
    for token in 0..3 {
        assert_eq!(
            r.route(call(token, stamp(2, 0, 0), ip_in(BASE_A))),
            Route::Pending
        );
    }
    assert_eq!(
        r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::PendingCapacity)
    );
    assert_eq!(r.pending_len(), 3);
}

#[test]
fn instance_ceiling_refuses_at_n_plus_one_and_never_reuses_ids() {
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            instances: 2,
            ..RouterLimits::default()
        },
    );
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    r.observe_legacy(observation(3, 0, 0, load(BASE_A)));
    let second = joined(r.route(call(2, stamp(3, 0, 0), ip_in(BASE_A))));
    assert_eq!(r.instances_minted(), 2);
    r.observe_legacy(observation(4, 0, 0, load(BASE_A)));
    assert_eq!(
        r.route(call(3, stamp(4, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::InstanceCapacity)
    );
    assert_eq!(r.instances_minted(), 2);
    assert!(first < second);
}

#[test]
fn range_ceiling_refuses_at_n_plus_one() {
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            ranges: 6,
            ..RouterLimits::default()
        },
    );
    let mut both = load(BASE_A);
    both.extend(load(BASE_B));
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, both)).0,
        ObserveOutcome::New
    );
    assert_eq!(r.ranges_retained(), 6);
    assert_eq!(
        r.observe_legacy(observation(3, 0, 0, load(BASE_A))).0,
        ObserveOutcome::RangeCapacity
    );
    assert_eq!(r.ranges_retained(), 6);
    assert_eq!(
        r.route(call(1, stamp(3, 0, 0), ip_in(BASE_A))),
        Route::Pending,
        "an unstored epoch is never joined"
    );
}

#[test]
fn retained_keys_are_bounded_and_evicted_calls_are_unknown() {
    let mut r = router();
    for local in 1..=(KEYS_PER_PROCESS_FILE as u64 + 1) {
        r.observe_legacy(observation(local, 0, 0, load(BASE_A)));
    }
    assert_eq!(r.ranges_retained(), KEYS_PER_PROCESS_FILE * 3);
    assert_eq!(
        r.route(call(1, stamp(1, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Evicted)
    );
    joined(r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A))));
}

#[test]
fn observed_registry_eviction_degrades_late_calls_to_unobserved() {
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    const C: u64 = 0xA3;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            observed_keys: 2,
            ..RouterLimits::default()
        },
    );
    assert_eq!(
        r.observe_legacy(observation_for(A, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    assert_eq!(
        r.observe_legacy(observation_for(B, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    // The third key evicts the smallest (stalest) one, freeing its ranges.
    assert_eq!(
        r.observe_legacy(observation_for(C, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    assert_eq!(r.counters().observed_evictions, 1);
    assert_eq!(r.ranges_retained(), 6);
    // The evicted key's late calls wait, then expire: they never join.
    assert_eq!(
        r.route(call_for(1, A, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    assert_eq!(
        r.expire_pending(A),
        vec![(1, Route::Unknown(UnknownReason::Unobserved))]
    );
    joined(r.route(call_for(2, C, stamp(2, 0, 0), ip_in(BASE_A))));
}

#[test]
fn faulted_registry_overflow_latches_coverage_refusal() {
    // P2-1: the evicted tombstone is indistinguishable from a new key, so
    // the overflow latches CoverageFault for every unknown key — while
    // keys with a retained observation keep continuity.
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    const C: u64 = 0xA3;
    const D: u64 = 0xA4;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            faulted_keys: 1,
            ..RouterLimits::default()
        },
    );
    let fault = |r: &mut InstanceRouter, cookie: u64| {
        r.observe_legacy(observation_for(cookie, 2, load(BASE_A)));
        let mut grown = load(BASE_A);
        grown.extend(load(BASE_B));
        assert_eq!(
            r.observe_legacy(observation_for(cookie, 2, grown)).0,
            ObserveOutcome::CoverageFault
        );
    };
    assert_eq!(
        r.observe_legacy(observation_for(D, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    fault(&mut r, A);
    assert_eq!(
        r.route(call_for(1, A, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    fault(&mut r, B);
    assert_eq!(r.counters().faulted_evictions, 1);
    // The evicted key and any genuinely new key are refused, never joined.
    assert_eq!(
        r.route(call_for(2, A, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    assert_eq!(
        r.observe_legacy(observation_for(C, 2, load(BASE_A))).0,
        ObserveOutcome::CoverageFault
    );
    assert_eq!(
        r.route(call_for(3, B, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    // The retained key keeps continuity and still joins.
    assert_eq!(
        r.observe_legacy(observation_for(D, 2, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    joined(r.route(call_for(4, D, stamp(2, 0, 0), ip_in(BASE_A))));
}

#[test]
fn latched_overflow_plus_era_change_refuses_everything_until_recreation() {
    // Availability cost, on record: once the P2-1 latch is set, a
    // fault-era change clears the retained observations that kept
    // continuity, after which every key is unknown and refused — fresh
    // observations included — until the router is recreated.
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    const D: u64 = 0xA4;
    let limits = RouterLimits {
        faulted_keys: 1,
        ..RouterLimits::default()
    };
    let mut r = InstanceRouter::new(domain(), limits);
    assert_eq!(
        r.observe_legacy(observation_for(D, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    let fault = |r: &mut InstanceRouter, cookie: u64| {
        r.observe_legacy(observation_for(cookie, 2, load(BASE_A)));
        let mut grown = load(BASE_A);
        grown.extend(load(BASE_B));
        assert_eq!(
            r.observe_legacy(observation_for(cookie, 2, grown)).0,
            ObserveOutcome::CoverageFault
        );
    };
    fault(&mut r, A);
    fault(&mut r, B);
    assert_eq!(
        r.observe_legacy(observation_for(D, 2, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    assert!(r.audit(1, 0, 0).is_empty());
    let mut fresh = observation_for(D, 2, load(BASE_A));
    fresh.reading.fault = 1;
    fresh.fence = r.fence();
    assert_eq!(r.observe_legacy(fresh).0, ObserveOutcome::CoverageFault);
    assert_eq!(
        r.route(call_for(1, D, stamp(2, 0, 1), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::CoverageFault)
    );
    // A recreated router accepts the same evidence again.
    let mut recreated = InstanceRouter::new(domain(), limits);
    assert!(recreated.audit(1, 0, 0).is_empty());
    let mut fresh = observation_for(D, 2, load(BASE_A));
    fresh.reading.fault = 1;
    fresh.fence = recreated.fence();
    assert_eq!(recreated.observe_legacy(fresh).0, ObserveOutcome::New);
    joined(recreated.route(call_for(1, D, stamp(2, 0, 1), ip_in(BASE_A))));
}

#[test]
fn fault_evict_reobserve_same_epoch_still_refuses_route() {
    // P2-1 (astra retro): evicting a coverage-fault tombstone must not let
    // the same discredited epoch re-join on re-observation.
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            faulted_keys: 1,
            ..RouterLimits::default()
        },
    );
    let fault = |r: &mut InstanceRouter, cookie: u64| {
        r.observe_legacy(observation_for(cookie, 2, load(BASE_A)));
        let mut grown = load(BASE_A);
        grown.extend(load(BASE_B));
        assert_eq!(
            r.observe_legacy(observation_for(cookie, 2, grown)).0,
            ObserveOutcome::CoverageFault
        );
    };
    fault(&mut r, A);
    fault(&mut r, B);
    assert_eq!(r.counters().faulted_evictions, 1);
    // Re-observing A's discredited epoch must still refuse: never New.
    assert_eq!(
        r.observe_legacy(observation_for(A, 2, load(BASE_A))).0,
        ObserveOutcome::CoverageFault
    );
    // And no call at that epoch may join, directly or via pending.
    assert_eq!(
        r.route(call_for(1, A, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::CoverageFault)
    );
}

#[test]
fn retired_cookie_eviction_still_refuses_delayed_observations() {
    // Astra follow-up: a saved StableObservation submitted after its
    // retirement was evicted must not be accepted as New.
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    const C: u64 = 0xA3;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            retired_cookies: 1,
            ..RouterLimits::default()
        },
    );
    let saved = observation_for(A, 2, load(BASE_A));
    assert_eq!(r.observe_legacy(saved.clone()).0, ObserveOutcome::New);
    assert!(r.retire_process(A).is_empty());
    assert!(r.retire_process(B).is_empty());
    assert_eq!(r.counters().retired_evictions, 1);
    // The delayed observation is refused, never New; its calls never join.
    assert_eq!(r.observe_legacy(saved).0, ObserveOutcome::Retired);
    assert_eq!(
        r.route(call_for(9, A, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Retired)
    );
    // A genuinely new cookie still joins: the ledger is per cookie.
    assert_eq!(
        r.observe_legacy(observation_for(C, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    joined(r.route(call_for(10, C, stamp(2, 0, 0), ip_in(BASE_A))));
}

#[test]
fn delayed_new_era_observation_across_retirement_eviction_and_reset_is_refused() {
    // The kernel fault advances while the router still knows0. A cached
    // seal predates the audit, while A's exact tombstone is evicted at N+1.
    // Neither the cached scan nor a late call can revive the terminal task:
    // the original fence refuses the scan and permanent death refuses calls.
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            retired_cookies: 1,
            ..RouterLimits::default()
        },
    );
    let mut cached = observation_for(A, 2, load(BASE_A));
    cached.reading.fault = 1;
    // Acquired before the router learns of the new era (fence 0).
    cached.fence = r.fence();
    assert!(r.retire_process(A).is_empty());
    assert!(r.retire_process(B).is_empty());
    assert_eq!(r.counters().retired_evictions, 1);
    assert!(r.audit(1, 0, 0).is_empty());
    assert_eq!(r.observe_legacy(cached).0, ObserveOutcome::StaleEra);
    assert_eq!(
        r.route(call_for(9, A, stamp(2, 0, 1), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Retired)
    );
    assert!(r.expire_pending(A).is_empty());
}

#[test]
fn retired_registry_eviction_preserves_retirement_refusal() {
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            retired_cookies: 1,
            ..RouterLimits::default()
        },
    );
    assert!(r.retire_process(A).is_empty());
    assert_eq!(
        r.route(call_for(1, A, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Retired)
    );
    assert!(r.retire_process(B).is_empty());
    assert_eq!(r.counters().retired_evictions, 1);
    // Permanent per-cookie death survives exact-cache eviction.
    assert_eq!(
        r.route(call_for(2, A, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Retired)
    );
    assert_eq!(
        r.route(call_for(3, B, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Retired)
    );
}

#[test]
fn retirement_ledger_leaves_unrelated_live_keys_available_across_eras() {
    const LIVE: u64 = 0xA0;
    const A: u64 = 0xA1;
    const B: u64 = 0xA2;
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            retired_cookies: 1,
            ..RouterLimits::default()
        },
    );
    // Other cookies' death cannot suppress this live cookie, even with a
    // smaller ticket and after an ordinary fault era clears observations.
    assert_eq!(
        r.observe_legacy(observation_for(LIVE, 2, load(BASE_A))).0,
        ObserveOutcome::New
    );
    assert!(r.retire_process(A).is_empty());
    assert!(r.retire_process(B).is_empty());
    assert_eq!(r.counters().retired_evictions, 1);
    assert_eq!(
        r.observe_legacy(observation_for(LIVE, 2, load(BASE_A))).0,
        ObserveOutcome::Continued
    );
    joined(r.route(call_for(1, LIVE, stamp(2, 0, 0), ip_in(BASE_A))));
    // Ordinary era changes retain negative metadata, while this unrelated
    // live cookie may acquire a fresh full observation.
    assert!(r.audit(1, 0, 0).is_empty());
    let mut old_era = observation_for(LIVE, 2, load(BASE_A));
    old_era.reading.fault = 0;
    assert_eq!(r.observe_legacy(old_era).0, ObserveOutcome::StaleEra);
    let mut rescanned = observation_for(LIVE, 2, load(BASE_A));
    rescanned.reading.fault = 1;
    assert_eq!(
        r.observe_legacy(fresh(&r, rescanned)).0,
        ObserveOutcome::New
    );
    joined(r.route(call_for(2, LIVE, stamp(2, 0, 1), ip_in(BASE_A))));
}

#[test]
fn a_fault_era_change_ends_every_observation_and_pending_call() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.route(call(2, stamp(3, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    let resolved = r.audit(1, 0, 0);
    assert_eq!(resolved, vec![(2, Route::Unknown(UnknownReason::FaultEra))]);
    assert_eq!(r.ranges_retained(), 0);
    // Calls stamped before the fault never join, even at identical epochs.
    assert_eq!(
        r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::FaultEra)
    );
    // An observation from the old era is refused; the new era mints anew.
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::StaleEra
    );
    r.observe_legacy(fresh(&r, observation(2, 0, 1, load(BASE_A))));
    let new = joined(r.route(call(4, stamp(2, 0, 1), ip_in(BASE_A))));
    assert_ne!(old, new);
}

#[test]
fn a_recursion_miss_increase_without_a_raise_latches_the_era() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let old = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    assert_eq!(
        r.route(call(2, stamp(3, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    // The loop passed new misses without raising the fault: the pending
    // call fails, retained observations are dropped, and the era latches.
    assert_eq!(
        r.audit(0, 0, 1),
        vec![(2, Route::Unknown(UnknownReason::FaultEra))]
    );
    assert_eq!(r.ranges_retained(), 0);
    assert_eq!(r.counters().miss_eras, 1);
    // A call stamped before the miss never joins afterwards — not even at
    // identical epochs — and a fresh scan at the old fault is refused: a
    // skipped relevant bump would leave stale epochs under changed ranges.
    assert_eq!(
        r.route(call(3, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::FaultEra)
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::StaleEra
    );
    // A late raise re-coheres the era: the new fault is observable again.
    assert!(r.audit(1, 0, 1).is_empty());
    r.observe_legacy(fresh(&r, observation(2, 0, 1, load(BASE_A))));
    let new = joined(r.route(call(4, stamp(2, 0, 1), ip_in(BASE_A))));
    assert_ne!(old, new);
    assert_eq!(r.counters().miss_eras, 1);
    // Any miss change latches, including a decrease (reloaded hooks restart
    // their counters): fail closed on the unknown skip window.
    assert_eq!(
        r.route(call(5, stamp(3, 0, 1), ip_in(BASE_A))),
        Route::Pending
    );
    assert_eq!(
        r.audit(1, 0, 0),
        vec![(5, Route::Unknown(UnknownReason::FaultEra))]
    );
    assert_eq!(
        r.route(call(6, stamp(2, 0, 1), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::FaultEra)
    );
}

#[test]
fn a_raise_covering_the_miss_advances_a_single_era() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    // The normal capture-loop order (raise, then audit with both changed)
    // advances once and needs no latch: the kernel fault covers the misses.
    assert!(r.audit(1, 0, 1).is_empty());
    assert_eq!(r.counters().eras, 1);
    assert_eq!(r.counters().miss_eras, 0);
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 1, load(BASE_A))))
            .0,
        ObserveOutcome::New
    );
    joined(r.route(call(1, stamp(2, 0, 1), ip_in(BASE_A))));
}

#[test]
fn hook_miss_raise_advancing_the_era_counts_skip_only() {
    // Scope-round instrumentation: a fault-era advance the capture loop
    // raised for hook misses only (note_hook_miss_era consumed by the
    // audit's take) counts as a skip-only era. A fault move with no miss
    // note, and a note with no fault move, count none.
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    r.note_hook_miss_era();
    assert!(r.audit(1, 0, 1).is_empty());
    assert_eq!(r.counters().eras, 1);
    assert_eq!(r.counters().skip_eras, 1);
    assert_eq!(r.counters().miss_eras, 0);
    // A fault move with no miss note advances the era but is not skip-only.
    assert!(r.audit(2, 0, 1).is_empty());
    assert_eq!(r.counters().eras, 2);
    assert_eq!(r.counters().skip_eras, 1);
    // A miss note with no fault move drops without counting, and never
    // leaks into the next audit.
    r.note_hook_miss_era();
    assert!(r.audit(2, 0, 1).is_empty());
    assert_eq!(r.counters().eras, 2);
    assert_eq!(r.counters().skip_eras, 1);
    assert!(r.audit(3, 0, 1).is_empty());
    assert_eq!(r.counters().eras, 3);
    assert_eq!(r.counters().skip_eras, 1);
}

#[test]
fn sticky_refusal_disables_routing_for_the_capture() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    assert_eq!(
        r.route(call(1, stamp(3, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    assert_eq!(
        r.audit(0, instance::STICKY_FORK_UNMARKED, 0),
        vec![(1, Route::Unknown(UnknownReason::Sticky))]
    );
    assert_eq!(
        r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Sticky)
    );
}

#[test]
fn retired_processes_free_state_and_refuse_late_calls() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    assert_eq!(
        r.route(call(1, stamp(3, 0, 0), ip_in(BASE_A))),
        Route::Pending
    );
    assert_eq!(
        r.retire_process(COOKIE),
        vec![(1, Route::Unknown(UnknownReason::Retired))]
    );
    assert_eq!(r.ranges_retained(), 0);
    assert_eq!(
        r.route(call(2, stamp(2, 0, 0), ip_in(BASE_A))),
        Route::Unknown(UnknownReason::Retired)
    );
    assert_eq!(
        r.observe_legacy(observation(2, 0, 0, load(BASE_A))).0,
        ObserveOutcome::Retired
    );
}

#[test]
fn other_processes_and_files_never_share_instances() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let mut other = call(1, stamp(2, 0, 0), ip_in(BASE_A));
    other.image.task_cookie = COOKIE + 1;
    assert_eq!(
        r.route(other),
        Route::Pending,
        "another process is unobserved"
    );
    let mut other_file = call(2, stamp(2, 0, 0), ip_in(BASE_A));
    other_file.entry.file_slot_plus1 += 1;
    other_file.ret = other_file.entry;
    assert_eq!(
        r.route(other_file),
        Route::Pending,
        "another file is unobserved"
    );
}

struct Scripted {
    epochs: VecDeque<EpochReading>,
    ranges: Vec<MapRange>,
    maps_reads: usize,
}

impl ScanReader for Scripted {
    fn epochs(&mut self) -> Result<EpochReading, String> {
        self.epochs
            .pop_front()
            .ok_or_else(|| "exhausted".to_string())
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, String> {
        self.maps_reads += 1;
        Ok(self.ranges.clone())
    }
}

#[test]
fn stable_scan_requires_equal_brackets_and_bounds_retries() {
    let mut moving = Scripted {
        epochs: [
            reading(1, 0, 0),
            reading(2, 0, 0),
            reading(2, 0, 0),
            reading(2, 0, 0),
        ]
        .into(),
        ranges: load(BASE_A),
        maps_reads: 0,
    };
    let observed = stable_scan(&mut moving, FILE, 3, 7).expect("second attempt is stable");
    assert_eq!(observed.reading, reading(2, 0, 0));
    assert_eq!(observed.fence, 7);
    assert_eq!(moving.maps_reads, 2);

    let mut never = Scripted {
        epochs: [
            reading(1, 0, 0),
            reading(2, 0, 0),
            reading(3, 0, 0),
            reading(4, 0, 0),
        ]
        .into(),
        ranges: load(BASE_A),
        maps_reads: 0,
    };
    assert_eq!(
        stable_scan(&mut never, FILE, 2, 0),
        Err(ScanRefusal::Unstable)
    );

    let mut global_moved = Scripted {
        epochs: [reading(1, 0, 0), reading(1, 1, 0)].into(),
        ranges: load(BASE_A),
        maps_reads: 0,
    };
    assert_eq!(
        stable_scan(&mut global_moved, FILE, 1, 0),
        Err(ScanRefusal::Unstable)
    );

    let mut no_cookie = Scripted {
        epochs: [EpochReading::default()].into(),
        ranges: Vec::new(),
        maps_reads: 0,
    };
    assert_eq!(
        stable_scan(&mut no_cookie, FILE, 1, 0),
        Err(ScanRefusal::NoCookie)
    );
}

#[test]
fn private_addresses_are_redacted_from_debug() {
    let ip = EntryIp::new(0x7f12_3456_789a);
    let range = MapRange::new(0x7f12_3456_0000, 0x7f12_3457_0000, 0x1000, true);
    let facts = call(9, stamp(2, 0, 0), 0x7f12_3456_789a);
    for rendered in [
        format!("{ip:?}"),
        format!("{range:?}"),
        format!("{facts:?}"),
    ] {
        for needle in ["7f123456789a", "7f1234560000", "139716164622490", "0x7f"] {
            assert!(!rendered.contains(needle), "{rendered} leaks {needle}");
        }
    }
}

#[test]
fn ranges_for_selects_exactly_the_maps_visible_file_key() {
    let maps = b"7f0000000000-7f0000001000 r--p 00000000 00:23 100 /lib/a.so\n\
7f0000001000-7f0000003000 r-xp 00001000 00:23 100 /lib/a.so\n\
7f0000004000-7f0000005000 r-xp 00001000 00:24 100 /other-dev\n\
7f0000006000-7f0000007000 r-xp 00001000 00:23 101 /other-ino\n\
7f0000008000-7f0000009000 rw-p 00000000 00:00 0\n";
    let entries = p11scope_manifest::maps::parse_maps(maps).expect("valid maps");
    let ranges = ranges_for(&entries, 0, 0x23, 100);
    assert_eq!(
        ranges,
        vec![
            MapRange::new(0x7f00_0000_0000, 0x7f00_0000_1000, 0, false),
            MapRange::new(0x7f00_0000_1000, 0x7f00_0000_3000, 0x1000, true),
        ]
    );
    assert!(
        ranges_for(&entries, 0, 0, 0).is_empty(),
        "anonymous never matches"
    );
}

/// The btrfs trap: two different files in different subvolumes show the same
/// maps `00:23 45598` (`i_sb->s_dev`, `i_ino`), while their map_files `stat()`
/// identities differ (0:37 vs 0:47 on the observed host). The maps key alone
/// would join the colliding file's load to the watched file's instance.
#[test]
fn colliding_maps_keys_are_confirmed_by_map_files_identity() {
    const WATCHED: MappedFileIdentity = MappedFileIdentity {
        dev: 37,
        ino: 45598,
    };
    const OTHER: MappedFileIdentity = MappedFileIdentity {
        dev: 47,
        ino: 45598,
    };
    let maps = b"7f0000000000-7f0000001000 r--p 00000000 00:23 45598 /usr/lib/provider.so\n\
7f0000001000-7f0000003000 r-xp 00001000 00:23 45598 /usr/lib/provider.so\n\
7f1000000000-7f1000001000 r--p 00000000 00:23 45598 /home/user/other.so\n\
7f1000001000-7f1000003000 r-xp 00001000 00:23 45598 /home/user/other.so\n";
    let entries = p11scope_manifest::maps::parse_maps(maps).expect("valid maps");
    let candidates = ranges_for(&entries, 0, 0x23, 45598);
    assert_eq!(
        candidates.len(),
        4,
        "the maps key cannot tell the files apart"
    );
    let stat = |start: u64, _end: u64| {
        Ok(if start >= 0x7f10_0000_0000 {
            OTHER
        } else {
            WATCHED
        })
    };

    let confirmed = confirm_identity(candidates.clone(), WATCHED, stat).expect("all stat");
    assert_eq!(
        confirmed,
        vec![
            MapRange::new(0x7f00_0000_0000, 0x7f00_0000_1000, 0, false),
            MapRange::new(0x7f00_0000_1000, 0x7f00_0000_3000, 0x1000, true),
        ]
    );

    // A call executing in the colliding file's text: with only the maps key
    // it joins a minted instance (the trap); confirmed ranges keep it out.
    let other_ip = 0x7f10_0000_0000 + TEXT;
    let mut keyed_only = router();
    keyed_only.observe_legacy(observation(1, 0, 0, candidates.clone()));
    joined(keyed_only.route(call(1, stamp(1, 0, 0), other_ip)));
    let mut exact = router();
    exact.observe_legacy(observation(1, 0, 0, confirmed));
    assert_eq!(
        exact.route(call(1, stamp(1, 0, 0), other_ip)),
        Route::Unknown(UnknownReason::IpOutside)
    );
    joined(exact.route(call(2, stamp(1, 0, 0), ip_in(0x7f00_0000_0000))));
    assert_eq!(exact.instances_minted(), 1);

    // An unreadable identity refuses the whole scan; nothing is kept.
    let mut seen = 0;
    let refused = confirm_identity(candidates, WATCHED, |start, end| {
        seen += 1;
        if seen == 3 {
            Err(format!("identity of mapped range {start:x}-{end:x}: gone"))
        } else {
            Ok(WATCHED)
        }
    });
    assert!(refused.is_err());
}

/// Repeated hook-miss eras over an unchanged load never use up the
/// instance ceiling: the first re-proof of each era whose ranges and local
/// epoch match the previous era reuses that era's instance, so IDs are
/// bounded by distinct loads, not by eras. The reuse is disclosed once
/// (continuity is uncertain across the miss).
#[test]
fn hook_miss_eras_reuse_the_instance_of_an_unchanged_load() {
    let mut r = InstanceRouter::new(
        domain(),
        RouterLimits {
            instances: 2,
            ..RouterLimits::default()
        },
    );
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    for fault in 1..=20u32 {
        r.note_hook_miss_era();
        r.audit(u64::from(fault), 0, 0);
        let (outcome, _) = r.observe_legacy(fresh(
            &r,
            observation(2, u64::from(fault), u64::from(fault), load(BASE_A)),
        ));
        assert_eq!(outcome, ObserveOutcome::Continued, "era {fault}");
        assert_eq!(
            r.route(call(
                u64::from(fault) + 1,
                stamp(2, fault, fault),
                ip_in(BASE_A)
            )),
            Route::Joined(first),
            "era {fault} joins the reused instance"
        );
    }
    assert_eq!(r.instances_minted(), 1);
    assert_eq!(r.counters().eras, 20);
    assert_eq!(r.counters().continued_across_miss_era, 20);
    let disclosed = r.take_reload_not_excluded();
    assert_eq!(disclosed.len(), 1, "the uncertain identity is named once");
    assert_eq!(disclosed[0].ids, vec![first]);
}

/// The reuse is narrow: a changed load, a moved local epoch, or an
/// ordinary (non-miss) fault era still mints.
#[test]
fn hook_miss_era_reuse_needs_the_same_load_and_local_epoch() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    // Moved load: mints.
    r.note_hook_miss_era();
    r.audit(1, 0, 0);
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 1, load(BASE_B))))
            .0,
        ObserveOutcome::New
    );
    let moved = joined(r.route(call(2, stamp(2, 0, 1), ip_in(BASE_B))));
    assert_ne!(moved, first);
    // Moved local epoch: mints.
    r.note_hook_miss_era();
    r.audit(2, 0, 0);
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(3, 0, 2, load(BASE_B))))
            .0,
        ObserveOutcome::New
    );
    let local = joined(r.route(call(3, stamp(3, 0, 2), ip_in(BASE_B))));
    assert_ne!(local, moved);
    // An ordinary fault era (no hook miss): mints.
    r.audit(3, 0, 0);
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(3, 0, 3, load(BASE_B))))
            .0,
        ObserveOutcome::New
    );
    let ordinary = joined(r.route(call(4, stamp(3, 0, 3), ip_in(BASE_B))));
    assert_ne!(ordinary, local);
    assert_eq!(r.instances_minted(), 4);
    assert_eq!(r.counters().continued_across_miss_era, 0);
}

/// A key not re-proven during one miss era keeps its carry into the next
/// miss era, and an image retired meanwhile never revives through it.
#[test]
fn hook_miss_era_carry_survives_unproven_eras_but_not_retirement() {
    let mut r = router();
    r.observe_legacy(observation(2, 0, 0, load(BASE_A)));
    let first = joined(r.route(call(1, stamp(2, 0, 0), ip_in(BASE_A))));
    for fault in 1..=3 {
        r.note_hook_miss_era();
        r.audit(fault, 0, 0);
    }
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 3, load(BASE_A))))
            .0,
        ObserveOutcome::Continued
    );
    assert_eq!(
        r.route(call(2, stamp(2, 0, 3), ip_in(BASE_A))),
        Route::Joined(first)
    );
    r.note_hook_miss_era();
    r.audit(4, 0, 0);
    r.retire_image(image(COOKIE, 0));
    assert_eq!(
        r.observe_legacy(fresh(&r, observation(2, 0, 4, load(BASE_A))))
            .0,
        ObserveOutcome::Retired
    );
}

/// A scan of `cookie` in fault era `fault` (local 2, global `global`).
fn miss_era_observation(
    r: &InstanceRouter,
    cookie: u64,
    global: u64,
    fault: u64,
    base: u64,
) -> StableObservation {
    let mut observation = observation_at(cookie, FILE, 2, global, load(base));
    observation.reading.fault = fault;
    fresh(r, observation)
}

/// The hook-miss carry counts against the same retained-key and private
/// range limits as live observations, and gives way first: after a miss
/// era, new loads evict carried entries before any live one, and a
/// carried re-proof never pushes either total past its limit.
#[test]
fn hook_miss_carry_counts_against_the_key_and_range_limits() {
    let limits = RouterLimits {
        observed_keys: 2,
        ranges: 6,
        ..RouterLimits::default()
    };
    let mut r = InstanceRouter::new(domain(), limits);
    let within = |r: &InstanceRouter, step: &str| {
        let (keys, carry_keys, carry_ranges) = r.retained_keys_and_carry();
        assert!(
            keys + carry_keys <= limits.observed_keys,
            "{step}: {keys} observed + {carry_keys} carried keys"
        );
        assert!(
            r.ranges_retained() + carry_ranges <= limits.ranges,
            "{step}: {} live + {carry_ranges} carried ranges",
            r.ranges_retained()
        );
    };
    for cookie in [0x51, 0x52] {
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, cookie, 0, 0, BASE_A))
                .0,
            ObserveOutcome::New
        );
    }
    within(&r, "two live keys");
    r.note_hook_miss_era();
    r.audit(1, 0, 0);
    within(&r, "both carried");
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x53, 0, 1, BASE_A))
            .0,
        ObserveOutcome::New,
        "a new load evicts a carried entry, never refuses"
    );
    within(&r, "a new key beside the carry");
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x52, 0, 1, BASE_A))
            .0,
        ObserveOutcome::Continued,
        "the surviving carried key still reuses its instance"
    );
    within(&r, "a carried re-proof");
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x51, 0, 1, BASE_A))
            .0,
        ObserveOutcome::RangeCapacity,
        "the evicted carry is a new load; live ranges are full, so it is \
         refused as any new load is (live state is never evicted for ranges)"
    );
    within(&r, "an evicted carry re-proven");
    assert_eq!(r.instances_minted(), 3);
}

/// At the key limit with live and carried keys both present (and ranges
/// to spare), a new key evicts a carried entry, never the live one.
#[test]
fn hook_miss_carry_gives_way_before_a_live_key_at_the_key_limit() {
    let limits = RouterLimits {
        observed_keys: 3,
        ranges: 100,
        ..RouterLimits::default()
    };
    let mut r = InstanceRouter::new(domain(), limits);
    for cookie in [0x51, 0x52] {
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, cookie, 0, 0, BASE_A))
                .0,
            ObserveOutcome::New
        );
    }
    r.note_hook_miss_era();
    r.audit(1, 0, 0);
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x53, 0, 1, BASE_A))
            .0,
        ObserveOutcome::New
    );
    let (keys, carry_keys, _) = r.retained_keys_and_carry();
    assert_eq!(
        (keys, carry_keys),
        (1, 2),
        "one live key beside two carried"
    );
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x54, 0, 1, BASE_A))
            .0,
        ObserveOutcome::New,
        "a new key at the limit evicts, never refuses"
    );
    let (keys, carry_keys, carry_ranges) = r.retained_keys_and_carry();
    assert_eq!(
        (keys, carry_keys),
        (2, 1),
        "one carried entry gave way; the live key stayed"
    );
    assert_eq!(
        r.counters().observed_evictions,
        0,
        "no live key was evicted"
    );
    assert!(keys + carry_keys <= limits.observed_keys);
    assert!(r.ranges_retained() + carry_ranges <= limits.ranges);
    assert_eq!(
        r.observe_legacy(miss_era_observation(&r, 0x52, 0, 1, BASE_A))
            .0,
        ObserveOutcome::Continued,
        "the surviving carried key still reuses its instance"
    );
    let (keys, carry_keys, carry_ranges) = r.retained_keys_and_carry();
    assert!(keys + carry_keys <= limits.observed_keys);
    assert!(r.ranges_retained() + carry_ranges <= limits.ranges);
    assert_eq!(r.instances_minted(), 4);
}

/// A storage_null move since the carried observation hides an
/// unattributed hook event (a reload the kernel could not record), not
/// only the miss: the re-proof mints, as within one era.
#[test]
fn hook_miss_era_reuse_needs_an_unmoved_storage_null_counter() {
    for (later, expected) in [
        (Some(9), ObserveOutcome::New),
        (Some(7), ObserveOutcome::Continued),
    ] {
        let mut r = router();
        r.note_storage_null(Some(7));
        r.observe_legacy(miss_era_observation(&r, COOKIE, 0, 0, BASE_A));
        r.note_hook_miss_era();
        r.audit(1, 0, 0);
        r.note_storage_null(later);
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, COOKIE, 0, 1, BASE_A))
                .0,
            expected,
            "storage_null 7 -> {later:?}"
        );
    }
}

/// A reuse that also crosses a global-epoch move inherits the global
/// taint, so calls joined through it count as joined across global.
#[test]
fn hook_miss_era_reuse_across_a_global_move_is_global_tainted() {
    for (global, tainted) in [(5u64, 1u64), (0, 0)] {
        let mut r = router();
        r.observe_legacy(miss_era_observation(&r, COOKIE, 0, 0, BASE_A));
        r.note_hook_miss_era();
        r.audit(1, 0, 0);
        assert_eq!(
            r.observe_legacy(miss_era_observation(&r, COOKIE, global, 1, BASE_A))
                .0,
            ObserveOutcome::Continued
        );
        joined(r.route(call(1, stamp(2, global as u32, 1), ip_in(BASE_A))));
        assert_eq!(
            r.counters().joined_across_global,
            tainted,
            "global 0 -> {global}"
        );
    }
}

/// Births-path router tables at two populations (64 and the
/// 4096-key cap): per-pass work over the retry and re-offer tables
/// is a bounded slice, never a sweep of the whole table.
mod births_tables_meter {
    use super::*;
    use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
    use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity as Q;

    /// Per-pass slice both tables share.
    const STRIDE: usize = 64;

    /// One observed file of `identity` (fresh image: `New`).
    fn observe_file(r: &mut InstanceRouter, identity: ImageIdentity, file: u32) {
        let proof = acquire_test_scan(
            domain(),
            identity,
            file,
            CompleteEpochs {
                local: 1,
                global: 0,
                fault: 0,
                sticky: 0,
                record_flags: 0,
            },
            load(BASE_A + (identity.task_cookie << 20) + (u64::from(file) << 16)),
            r.fence(),
        )
        .expect("scan acquires");
        let _ = r.observe(proof);
    }

    fn capped(n: usize) -> InstanceRouter {
        InstanceRouter::new(
            domain(),
            RouterLimits {
                observed_keys: n,
                ..RouterLimits::default()
            },
        )
    }

    /// A full retry table of live (observed) entries: one pass of
    /// 64 first calls on unobserved keys arms at the cap 64 times.
    /// Each arm may sweep only a bounded slice; before the cursor,
    /// every arm swept the whole table (64 x 4096 visits).
    #[test]
    fn retry_arms_at_the_cap_sweep_a_bounded_slice_per_pass() {
        let mut seen = Vec::new();
        for n in [64usize, 4096] {
            let mut r = capped(n);
            for k in 0..n as u64 {
                let key = image(1 + k, 1);
                observe_file(&mut r, key, FILE);
                r.note_routed_call(key, FILE, Some(Q::scripted(1)));
            }
            assert_eq!(r.birth_retry.len(), n, "the retry table is full at {n}");
            r.reset_router_visits_for_test();
            for k in 0..STRIDE as u64 {
                r.note_routed_call(image(1 + k, 2), FILE, Some(Q::scripted(2)));
            }
            let visits = r.router_visits_for_test();
            assert!(
                visits <= STRIDE,
                "64 arms at the cap visit {visits} retry rows over {n} live entries"
            );
            assert_eq!(r.birth_retry.len(), n, "live entries are never swept out");
            seen.push(visits);
        }
        assert!(
            seen[1] <= seen[0],
            "cap arms do not grow with the table: {seen:?}"
        );
    }

    /// An arm the full table cannot take is counted, never silent:
    /// the cumulative counter and the undisclosed tally both name
    /// each one, and the tally empties when the Births tail takes it.
    #[test]
    fn unarmed_arms_at_the_cap_are_counted_for_disclosure() {
        let mut r = capped(STRIDE);
        for k in 0..STRIDE as u64 {
            let key = image(1 + k, 1);
            observe_file(&mut r, key, FILE);
            r.note_routed_call(key, FILE, Some(Q::scripted(1)));
        }
        assert_eq!(
            r.counters().retry_unarmed_at_cap,
            0,
            "a table with room arms all"
        );
        for k in 0..10u64 {
            r.note_routed_call(image(1 + k, 2), FILE, Some(Q::scripted(2)));
        }
        assert_eq!(r.birth_retry.len(), STRIDE, "every live retry stays");
        assert_eq!(
            r.counters().retry_unarmed_at_cap,
            10,
            "ten arms failed closed"
        );
        assert_eq!(
            r.take_retry_unarmed_at_cap(),
            10,
            "all ten wait to be disclosed"
        );
        assert_eq!(r.take_retry_unarmed_at_cap(), 0, "taken once");
        assert_eq!(
            r.counters().retry_unarmed_at_cap,
            10,
            "the run total keeps counting"
        );
    }

    /// Budget resumption visits only the entries due this pass: a
    /// table of keys spent three times in one pass visits nothing on
    /// the two quiet passes, then exactly the table on the pass they
    /// all fall due. Before the expiry index, every pass swept the
    /// whole table.
    #[test]
    fn reoffer_resume_visits_only_due_entries() {
        for n in [64usize, 4096] {
            let mut r = router();
            for k in 0..n as u64 {
                let key = image(1 + k, 1);
                for _ in 0..3 {
                    observe_file(&mut r, key, FILE);
                    assert!(r.evict_for_birth_reoffer(key, FILE), "spend {k} of {n}");
                }
            }
            assert_eq!(r.birth_reoffers.len(), n, "{n} spent keys are tabled");
            for quiet in 0..2 {
                r.reset_router_visits_for_test();
                r.resume_reoffer_budgets();
                assert_eq!(
                    r.router_visits_for_test(),
                    0,
                    "quiet pass {quiet} visits no budget rows over {n} entries"
                );
                assert_eq!(r.birth_reoffers.len(), n, "nothing repaid in full yet");
            }
            r.reset_router_visits_for_test();
            r.resume_reoffer_budgets();
            assert_eq!(
                r.router_visits_for_test(),
                n,
                "the due pass visits each repaid entry once"
            );
            assert_eq!(r.birth_reoffers.len(), 0, "every entry repaid out");
        }
    }

    /// The at-cap sweep drops the first corpse after its cursor
    /// (a retry whose key has no observation), resumes after it on
    /// the next arm, keeps live retries, fails closed once the
    /// pass's budget is spent, and refills at the next scan pass.
    #[test]
    fn retry_sweep_resumes_from_its_cursor_and_refills_per_pass() {
        let mut r = capped(4);
        // Two live retries (observed, cookies 1 and 2) and two
        // corpses (first calls before any scan, cookies 3 and 4).
        for cookie in [1u64, 2] {
            observe_file(&mut r, image(cookie, 1), FILE);
        }
        for cookie in [3u64, 4] {
            r.note_routed_call(image(cookie, 1), FILE, Some(Q::scripted(1)));
        }
        assert_eq!(r.birth_retry.len(), 4);
        let key = |cookie: u64| (ImageKey::from(image(cookie, 1)), FILE);
        r.reset_router_visits_for_test();
        r.note_routed_call(image(5, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(r.router_visits_for_test(), 3, "examines 1, 2, then drops 3");
        assert!(
            !r.birth_retry.contains_key(&key(3)),
            "the first corpse goes"
        );
        assert!(r.birth_retry.contains_key(&key(5)), "the new key arms");
        assert_eq!(r.retry_sweep_cursor, Some(key(3)));
        r.reset_router_visits_for_test();
        r.note_routed_call(image(6, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(r.router_visits_for_test(), 1, "resumes after 3: drops 4");
        assert!(!r.birth_retry.contains_key(&key(4)));
        assert!(r.birth_retry.contains_key(&key(6)));
        assert!(
            r.birth_retry.contains_key(&key(1)) && r.birth_retry.contains_key(&key(2)),
            "live retries are never dropped"
        );
        assert_eq!(r.retry_sweep_budget, RETRY_SWEEP_PER_PASS - 4);
        // Leave one row of budget: the table holds live 1 and 2 and
        // the corpses 5 and 6 (first calls, never scanned).
        r.retry_sweep_budget = 1;
        r.reset_router_visits_for_test();
        r.note_routed_call(image(7, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(r.router_visits_for_test(), 1, "one row left to examine");
        assert!(
            !r.birth_retry.contains_key(&key(5)),
            "the next row after 4 is the corpse 5"
        );
        assert!(r.birth_retry.contains_key(&key(7)));
        r.reset_router_visits_for_test();
        r.note_routed_call(image(8, 1), FILE, Some(Q::scripted(2)));
        assert_eq!(
            r.router_visits_for_test(),
            0,
            "a spent budget examines nothing"
        );
        assert!(!r.birth_retry.contains_key(&key(8)), "the arm fails closed");
        r.begin_scan_pass();
        assert_eq!(
            r.retry_sweep_budget, RETRY_SWEEP_PER_PASS,
            "the pass refills"
        );
        r.note_routed_call(image(8, 1), FILE, Some(Q::scripted(3)));
        assert!(
            r.birth_retry.contains_key(&key(8)),
            "the refilled sweep frees a slot"
        );
    }

    /// Differential against the former sweep: a model table that
    /// repays one spend per pass for every key and drops it at zero
    /// answers every re-offer and every outstanding count exactly as
    /// the expiry index does, over a pseudo-random run on a
    /// three-key table with five keys contending.
    #[test]
    fn reoffer_expiry_index_matches_the_sweep_model() {
        use std::collections::BTreeMap;
        let mut r = capped(3);
        let mut model: BTreeMap<u64, u8> = BTreeMap::new();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut repaid_out = 0usize;
        for step in 0..4000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if seed.is_multiple_of(3) {
                r.resume_reoffer_budgets();
                let before = model.len();
                model.retain(|_, spent| {
                    *spent -= 1;
                    *spent > 0
                });
                repaid_out += before - model.len();
            } else {
                let cookie = 1 + (seed >> 8) % 5;
                let key = image(cookie, 1);
                if !r.observed.contains_key(&(ImageKey::from(key), FILE)) {
                    observe_file(&mut r, key, FILE);
                }
                let spent = model.get(&cookie).copied().unwrap_or(0);
                let want = spent < 3 && !(spent == 0 && model.len() >= 3);
                if want {
                    model.insert(cookie, spent + 1);
                }
                assert_eq!(
                    r.evict_for_birth_reoffer(key, FILE),
                    want,
                    "step {step}: re-offer of cookie {cookie} at {spent} spent"
                );
            }
            assert_eq!(
                r.birth_reoffers.len(),
                model.len(),
                "step {step}: table size"
            );
            assert_eq!(
                r.reoffer_expiry.len(),
                model.len(),
                "step {step}: index size"
            );
            for cookie in 1..=5u64 {
                assert_eq!(
                    r.reoffer_spent(&(ImageKey::from(image(cookie, 1)), FILE)),
                    model.get(&cookie).copied().unwrap_or(0),
                    "step {step}: outstanding spends of cookie {cookie}"
                );
            }
        }
        assert!(
            repaid_out > 100,
            "non-vacuous: {repaid_out} entries repaid out"
        );
    }

    /// Retirement drops a key's re-offer entry together with its
    /// expiry row (image and task retirement both), so the index
    /// never outlives its table.
    #[test]
    fn retirement_drops_reoffer_expiry_rows() {
        let mut r = router();
        for cookie in [1u64, 2, 3] {
            observe_file(&mut r, image(cookie, 1), FILE);
            assert!(r.evict_for_birth_reoffer(image(cookie, 1), FILE));
        }
        assert_eq!(r.reoffer_expiry.len(), 3);
        r.retire_image(image(1, 1));
        assert_eq!(
            (r.birth_reoffers.len(), r.reoffer_expiry.len()),
            (2, 2),
            "image retirement drops both rows"
        );
        let _ = r.retire_process(2);
        assert_eq!(
            (r.birth_reoffers.len(), r.reoffer_expiry.len()),
            (1, 1),
            "task retirement drops both rows"
        );
    }

    /// A re-arm walks its image in slices from a cursor, peeking one
    /// row past each slice, and stops at the last file observed when
    /// it opened: a file sighted later above it keeps its own retry.
    #[test]
    fn rearm_slices_resume_and_stop_at_the_opened_extent() {
        let mut r = router();
        let fat = image(1, 1);
        for file in 0..10 {
            observe_file(&mut r, fat, file);
        }
        let mut cursor = r.open_rearm(fat).expect("an observed image opens");
        observe_file(&mut r, fat, 20);
        r.note_routed_call(fat, 20, Some(Q::scripted(9)));
        assert!(
            r.birth_sighting_may_offer(fat, 20),
            "file 20 waits with its call"
        );
        let mut slices = Vec::new();
        loop {
            r.reset_router_visits_for_test();
            let slice = r.rearm_image_slice(fat, cursor, 4);
            slices.push((slice.rows, r.router_visits_for_test()));
            match slice.rest {
                Some(next) => cursor = next,
                None => break,
            }
        }
        assert_eq!(
            slices,
            vec![(4, 5), (4, 5), (2, 2)],
            "4 + 4 + 2 rows, each slice peeking one row past its end"
        );
        assert!(
            r.birth_sighting_may_offer(fat, 20),
            "the later sighting above the extent keeps its waiting call"
        );
        assert!(
            r.open_rearm(image(9, 9)).is_none(),
            "an unknown image opens nothing"
        );
        r.retire_image(fat);
        assert!(r.open_rearm(fat).is_none(), "a retired image opens nothing");
        let stale = r.rearm_image_slice(fat, cursor, 4);
        assert_eq!(
            (stale.rows, stale.rest),
            (0, None),
            "a retired image re-arms nothing"
        );
    }

    /// A re-arm opened over an image leaves every retry armed after
    /// it opened to its owner, as if the re-arm had run whole at
    /// open: a file sighted inside the span mid-walk and a first
    /// call routed mid-walk on a waiting retry both keep their
    /// call, while a retry whose call predates the open restarts.
    #[test]
    fn rearm_leaves_retries_armed_after_it_opened() {
        let mut r = router();
        let fat = image(1, 1);
        for file in (0..20).step_by(2) {
            observe_file(&mut r, fat, file);
        }
        // File 4's call predates the open: the re-arm restarts it.
        r.note_routed_call(fat, 4, Some(Q::scripted(1)));
        assert!(r.birth_sighting_may_offer(fat, 4));
        let cursor = r.open_rearm(fat).expect("observed image opens");
        let first = r.rearm_image_slice(fat, cursor, 2);
        assert_eq!((first.rows, first.rearmed), (2, 2), "files 0 and 2");
        let mut cursor = first.rest.expect("more rows");
        // Mid-walk: file 7 is sighted inside the span and calls;
        // waiting file 8 takes its first call.
        observe_file(&mut r, fat, 7);
        r.note_routed_call(fat, 7, Some(Q::scripted(2)));
        r.note_routed_call(fat, 8, Some(Q::scripted(3)));
        let mut rows = first.rows;
        loop {
            let slice = r.rearm_image_slice(fat, cursor, 2);
            rows += slice.rows;
            assert_eq!(slice.rearmed, slice.rows, "every walked row stays armed");
            match slice.rest {
                Some(next) => cursor = next,
                None => break,
            }
        }
        assert_eq!(rows, 11, "ten files open, plus file 7 inside the span");
        assert!(
            !r.birth_sighting_may_offer(fat, 4),
            "a call from before the open restarts with the re-arm"
        );
        assert!(
            r.birth_sighting_may_offer(fat, 7),
            "a file sighted mid-walk keeps its own call"
        );
        assert!(
            r.birth_sighting_may_offer(fat, 8),
            "a first call routed mid-walk keeps its offer"
        );
    }

    /// A sliced re-arm acts as if it ran whole at its open: the
    /// first call routed after the open is the key's usable call,
    /// whether the walk has not reached its row yet (the row held a
    /// call from before the open), has already re-armed it, or the
    /// row held none. A call from before the open restarts only on
    /// a row observed at the open; a row first sighted mid-walk
    /// (behind or ahead of the cursor), never sighted, or past the
    /// span keeps its first call. Once the walk ends, a later call
    /// never displaces the first.
    #[test]
    fn rearm_keeps_the_first_call_routed_after_it_opened() {
        let mut r = router();
        let fat = image(1, 1);
        for file in [0, 2, 3, 5] {
            observe_file(&mut r, fat, file);
        }
        // Calls from before the open: files 0 and 3 (sighted), and
        // pre-armed files 1 and 4 (inside the span, not yet sighted)
        // and 9 (past it).
        for file in [0, 1, 3, 4, 9] {
            r.note_routed_call(fat, file, Some(Q::scripted(10 + u64::from(file))));
        }
        let cursor = r.open_rearm(fat).expect("observed image opens");
        assert_eq!(r.rearm_open_len_for_test(), 1, "the open is tracked");
        let first = r.rearm_image_slice(fat, cursor, 2);
        assert_eq!((first.rows, first.rearmed), (2, 2), "files 0 and 2");
        // Mid-walk: file 1 is sighted behind the cursor and file 4
        // ahead of it, both after their pre-open calls. Then calls:
        // file 3 twice (pre-open call, row not reached), file 2 (row
        // already re-armed), file 5 (no call yet), and second calls
        // on files 1, 4 and 9, which the walk never restarts.
        r.note_routed_call(fat, 4, Some(Q::scripted(24)));
        observe_file(&mut r, fat, 1);
        observe_file(&mut r, fat, 4);
        for (file, call) in [
            (3, 23),
            (3, 33),
            (2, 22),
            (5, 25),
            (1, 21),
            (4, 34),
            (9, 29),
        ] {
            r.note_routed_call(fat, file, Some(Q::scripted(call)));
        }
        let rest = r.rearm_image_slice(fat, first.rest.expect("more rows"), 8);
        assert_eq!(
            (rest.rows, rest.rearmed, rest.rest),
            (3, 3, None),
            "files 3, 4 and 5"
        );
        assert_eq!(
            r.rearm_open_len_for_test(),
            0,
            "the ended walk is forgotten"
        );
        // A later call after the walk never displaces the first.
        r.note_routed_call(fat, 3, Some(Q::scripted(43)));
        assert!(
            !r.birth_sighting_may_offer(fat, 0),
            "a call from before the open restarts with the re-arm"
        );
        observe_file(&mut r, fat, 9);
        for (file, call, label) in [
            (3, 23, "the first post-open call survives the later walk"),
            (2, 22, "a call on a re-armed row is kept"),
            (5, 25, "a first call on a call-less row is kept"),
            (1, 11, "a row sighted behind the walk keeps its first call"),
            (
                4,
                14,
                "a row sighted ahead of the walk keeps its first call",
            ),
            (9, 19, "a row past the walk keeps its first call"),
        ] {
            assert!(r.birth_sighting_may_offer(fat, file), "{label}");
            assert!(r.note_birth_offer(fat, file, Q::scripted(call)), "{label}");
        }
    }

    /// A retry leaves with its key's observation on every path that
    /// drops observations, so no stale retry waits for a sweep: the
    /// re-offer eviction and the coverage and exhaustion clears.
    #[test]
    fn retries_leave_with_their_observation() {
        type DropObservations = fn(&mut InstanceRouter);
        let paths: [(&str, DropObservations); 8] = [
            ("re-offer eviction", |r| {
                for cookie in 1..=3 {
                    assert!(r.evict_for_birth_reoffer(image(cookie, 1), FILE));
                }
            }),
            ("image coverage fault", |r| {
                let _ = r.fail_image_coverage();
            }),
            ("quantum coverage fault", |r| {
                let _ = r.fail_quantum_coverage();
            }),
            ("exhaustion refusal", |r| {
                let _ = r.refuse_exhaustion();
            }),
            // The audit's four observation-dropping arms, one each.
            ("audit authority failure", |r| {
                let _ = r.audit(u64::from(u32::MAX) + 1, 0, r.misses);
                assert!(r.authority_failed);
            }),
            ("audit fence overflow", |r| {
                r.fence = u64::MAX;
                let _ = r.audit(r.fault + 1, 0, r.misses);
                assert!(r.authority_failed);
            }),
            ("audit fault era", |r| {
                let eras = r.counters.eras;
                let _ = r.audit(r.fault + 1, 0, r.misses);
                assert!(!r.authority_failed && r.counters.eras == eras + 1);
            }),
            ("audit miss era", |r| {
                let miss_eras = r.counters.miss_eras;
                let _ = r.audit(r.fault, 0, r.misses + 1);
                assert_eq!(r.counters.miss_eras, miss_eras + 1);
            }),
        ];
        for (path, drop_observations) in paths {
            let mut r = router();
            for cookie in 1..=3 {
                observe_file(&mut r, image(cookie, 1), FILE);
                r.note_routed_call(image(cookie, 1), FILE, Some(Q::scripted(cookie)));
            }
            // A call before any sighting keeps its pre-armed retry.
            r.note_routed_call(image(9, 1), FILE, Some(Q::scripted(9)));
            assert_eq!(
                r.birth_retry.len(),
                4,
                "{path}: three sighted, one pre-armed"
            );
            drop_observations(&mut r);
            assert_eq!(
                r.birth_retry.len(),
                1,
                "{path}: only the pre-armed retry (never observed) stays"
            );
            assert!(
                r.birth_retry
                    .contains_key(&(ImageKey::from(image(9, 1)), FILE))
            );
        }
    }

    /// A re-arm of an image the retirement ledger covers re-arms
    /// nothing even while its rows linger: a later exec's retirement
    /// retires every earlier exec of the task through the ledger
    /// without dropping their observations.
    #[test]
    fn rearm_of_a_ledger_retired_image_walks_nothing() {
        let mut r = InstanceRouter::new(
            domain(),
            RouterLimits {
                retired_cookies: 0,
                ..RouterLimits::default()
            },
        );
        let old = image(1, 1);
        for file in 0..4 {
            observe_file(&mut r, old, file);
        }
        let cursor = r.open_rearm(old).expect("observed image opens");
        let _ = r.retire_image(image(1, 2));
        assert!(
            r.observed.contains_key(&(ImageKey::from(old), 0)),
            "the old rows linger"
        );
        r.reset_router_visits_for_test();
        let slice = r.rearm_image_slice(old, cursor, 4);
        assert_eq!(
            (slice.rows, slice.rest),
            (0, None),
            "a retired image re-arms nothing"
        );
        assert_eq!(r.router_visits_for_test(), 0, "and walks nothing");
        assert!(r.open_rearm(old).is_none(), "nor opens");
    }
}

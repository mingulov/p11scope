//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs

use super::*;
use std::cell::RefCell;

/// The read-error attribution shared with the completed path:
/// echo-matching budget trips degrade per item; unreadable,
/// desynced, generic, unknown and clean completions stay
/// Stream. Counters never override a recorded cause.
#[test]
fn trip_refusal_for_decision_table() {
    use ImageQueryRefusal::{Deadline, Stream};
    // Distinct sentinels for every field: substituting the
    // installed control, a default, or any other field for the
    // recorded block changes the typed refusal.
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = |failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 55_055,
        emitted: 66_066,
        failed,
    };
    assert_eq!(trip_refusal_for(None, &control), Stream);
    assert_eq!(trip_refusal_for(Some(&done(2)), &control), Deadline);
    assert_eq!(trip_refusal_for(Some(&done(3)), &control), Deadline);
    assert_eq!(trip_refusal_for(Some(&done(1)), &control), Stream);
    assert_eq!(trip_refusal_for(Some(&done(0)), &control), Stream);
    assert_eq!(trip_refusal_for(Some(&done(424_242)), &control), Stream);
    let mut stale = done(3);
    stale.visit_limit = 33_034;
    assert_eq!(trip_refusal_for(Some(&stale), &control), Stream);
}

struct Script {
    log: RefCell<Vec<&'static str>>,
}
impl Script {
    fn new() -> Self {
        Self {
            log: RefCell::new(Vec::new()),
        }
    }
    fn note(&self, step: &'static str) {
        self.log.borrow_mut().push(step);
    }
    fn order(&self) -> Vec<&'static str> {
        self.log.borrow().clone()
    }
}

/// The bracketed query behind `query_images_raised`: budget,
/// pre-audit, query, post-audit (even when the query refused),
/// budget; a pre-audit refusal runs nothing further; a
/// post-audit refusal wins over the query's own refusal; the
/// raised flag is the union of both audits.
#[test]
fn bracketed_query_order_errors_and_union() {
    use ImageQueryRefusal::{Custody, Deadline, Stream};
    type Batch = u32;
    fn run(
        script: &mut Script,
        pre: Result<bool, ImageQueryRefusal>,
        query: Result<Batch, ImageQueryRefusal>,
        post: Result<bool, ImageQueryRefusal>,
    ) -> Result<(Batch, bool), ImageQueryRefusal> {
        use std::collections::VecDeque;
        let audits = RefCell::new(VecDeque::from([pre, post]));
        bracketed_query(
            script,
            |s| {
                s.note("audit");
                audits.borrow_mut().pop_front().unwrap()
            },
            |s| {
                s.note("run");
                query
            },
            |s| {
                s.note("budget");
                Ok(())
            },
        )
    }
    for (pre_raised, post_raised) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut script = Script::new();
        assert_eq!(
            run(&mut script, Ok(pre_raised), Ok(424_242), Ok(post_raised)),
            Ok((424_242, pre_raised || post_raised)),
            "whole (batch, union) of pre={pre_raised} post={post_raised}"
        );
        assert_eq!(
            script.order(),
            ["budget", "audit", "run", "audit", "budget"],
            "both audits and both budget checks run"
        );
    }
    // First-audit refusal: nothing else runs.
    let mut script = Script::new();
    assert_eq!(
        run(&mut script, Err(Stream), Ok(424_242), Ok(false)),
        Err(Stream)
    );
    assert_eq!(script.order(), ["budget", "audit"]);
    // Query refusal: the second audit still runs, then the
    // query's refusal propagates.
    let mut script = Script::new();
    assert_eq!(
        run(&mut script, Ok(false), Err(Deadline), Ok(true)),
        Err(Deadline)
    );
    assert_eq!(
        script.order(),
        ["budget", "audit", "run", "audit", "budget"]
    );
    // Second-audit refusal wins over the query's refusal.
    let mut script = Script::new();
    assert_eq!(
        run(&mut script, Ok(false), Err(Deadline), Err(Custody)),
        Err(Custody)
    );
    assert_eq!(script.order(), ["budget", "audit", "run", "audit"]);
}

/// The live scan source's query extraction: the session's
/// raised flag reaches the bracket unchanged, a foreign
/// domain refuses Stream, an empty batch refuses Unknown.
#[test]
fn live_query_image_passes_raised_through() {
    use ImageQueryRefusal::{Stream, Unknown};
    let domain = NativeDomainId::mint();
    let batch = |domain: NativeDomainId, images: BTreeMap<u64, ImageIdentity>| ImageQueryBatch {
        domain,
        images,
    };
    // Distinct sentinels: the first map value is forwarded,
    // never the key, a later entry, or a default image.
    let image = ImageIdentity {
        task_cookie: 101_101,
        exec_id: 202_202,
    };
    let later = ImageIdentity {
        task_cookie: 303_303,
        exec_id: 404_404,
    };
    let one = || batch(domain, BTreeMap::from([(111_111, image), (222_222, later)]));
    assert_eq!(
        live_query_image(one(), true, Some(domain)),
        Ok((image, true))
    );
    assert_eq!(
        live_query_image(one(), false, Some(domain)),
        Ok((image, false))
    );
    assert_eq!(
        live_query_image(one(), true, Some(NativeDomainId::mint())),
        Err(Stream),
        "foreign domain refuses"
    );
    assert_eq!(
        live_query_image(one(), true, None),
        Err(Stream),
        "missing domain refuses"
    );
    assert_eq!(
        live_query_image(batch(domain, BTreeMap::new()), true, Some(domain)),
        Err(Unknown),
        "empty batch refuses"
    );
}

/// The `run()` read-error dispatch: a Stream read is
/// attributed through the recorded control the kernel wrote
/// (read exactly once, only on that path); echo-matching
/// visit/deadline trips degrade to Deadline, every other
/// recorded shape stays Stream, and non-Stream errors and
/// successes pass through without reading the control.
#[test]
fn read_error_outcome_attributes_stream_through_recorded_control() {
    use ImageQueryRefusal::{Custody, Deadline, Stream};
    use std::cell::Cell;
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let done = |failed: u64| QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 55_055,
        emitted: 66_066,
        failed,
    };
    let reads = Cell::new(0usize);
    let stream_case = |recorded: Option<QueryControl>| {
        reads.set(0);
        let outcome = read_error_outcome(Err::<u32, _>(Stream), &control, || {
            reads.set(reads.get() + 1);
            recorded
        });
        (outcome.err(), reads.get())
    };
    assert_eq!(stream_case(Some(done(2))), (Some(Deadline), 1));
    assert_eq!(stream_case(Some(done(3))), (Some(Deadline), 1));
    assert_eq!(stream_case(Some(done(1))), (Some(Stream), 1));
    assert_eq!(stream_case(Some(done(0))), (Some(Stream), 1));
    assert_eq!(stream_case(Some(done(424_242))), (Some(Stream), 1));
    assert_eq!(stream_case(None), (Some(Stream), 1));
    let mut stale = done(3);
    stale.visit_limit = 33_034;
    assert_eq!(stream_case(Some(stale)), (Some(Stream), 1));
    reads.set(0);
    assert_eq!(
        read_error_outcome(Ok(424_242u32), &control, || {
            reads.set(reads.get() + 1);
            Some(done(3))
        }),
        Ok(424_242)
    );
    assert_eq!(reads.get(), 0, "success never reads the control");
    assert_eq!(
        read_error_outcome(Err::<u32, _>(Custody), &control, || {
            reads.set(reads.get() + 1);
            Some(done(3))
        })
        .err(),
        Some(Custody)
    );
    assert_eq!(reads.get(), 0, "non-Stream errors never read the control");
}

/// The receipt bracket's stale decision: unchanged epochs and
/// images seal only when the after-query audit did not raise.
#[test]
fn receipt_is_stale_decision_table() {
    // Distinct sentinels for every field of both epoch reads
    // and both images: substituting any one input for another
    // flips exactly the case that isolates it.
    let epochs = CompleteEpochs {
        local: 11_011,
        global: 22_022,
        fault: 33_033,
        sticky: 44_044,
        record_flags: 55_055,
    };
    let moved = CompleteEpochs {
        fault: 66_066,
        ..epochs
    };
    let image = ImageIdentity {
        task_cookie: 101_101,
        exec_id: 202_202,
    };
    let other_exec = ImageIdentity {
        task_cookie: 101_101,
        exec_id: 303_303,
    };
    let other_cookie = ImageIdentity {
        task_cookie: 404_404,
        exec_id: 202_202,
    };
    assert!(!receipt_is_stale(&epochs, &epochs, image, image, false));
    assert!(receipt_is_stale(&moved, &epochs, image, image, false));
    assert!(receipt_is_stale(&epochs, &epochs, image, other_exec, false));
    assert!(receipt_is_stale(
        &epochs,
        &epochs,
        image,
        other_cookie,
        false
    ));
    assert!(
        receipt_is_stale(&epochs, &epochs, image, image, true),
        "after-query raise stales an otherwise unchanged bracket"
    );
}

/// The live scan's query route over a scripted raised source:
/// the source's raised flag reaches the bracket unchanged and
/// exactly the scanned pin is queried.
#[test]
fn live_scan_query_passes_raised_through() {
    use std::cell::Cell;
    struct Fake {
        domain: Option<NativeDomainId>,
        batch: Option<ImageQueryBatch>,
        raised: bool,
        calls: Cell<usize>,
        pins: Cell<usize>,
    }
    impl RaisedImageQuery for Fake {
        fn raised_query(
            &mut self,
            pins: &[&crate::process::PidPin],
            _window: ReadWindow,
        ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal> {
            self.calls.set(self.calls.get() + 1);
            self.pins.set(pins.len());
            Ok((self.batch.take().unwrap(), self.raised))
        }
        fn query_domain(&self) -> Option<NativeDomainId> {
            self.domain
        }
    }
    let domain = NativeDomainId::mint();
    let image = ImageIdentity {
        task_cookie: 101_101,
        exec_id: 202_202,
    };
    let later = ImageIdentity {
        task_cookie: 303_303,
        exec_id: 404_404,
    };
    let batch = || ImageQueryBatch {
        domain,
        images: BTreeMap::from([(111_111, image), (222_222, later)]),
    };
    let pin = crate::process::PidPin::open(std::process::id()).unwrap();
    let window =
        ReadWindow::new(16_384, Instant::now() + std::time::Duration::from_secs(60)).unwrap();
    let mut fake = Fake {
        domain: Some(domain),
        batch: Some(batch()),
        raised: true,
        calls: Cell::new(0),
        pins: Cell::new(0),
    };
    assert_eq!(
        live_scan_query(&mut fake, &pin, window),
        Ok((image, true)),
        "the raised flag reaches the scan bracket unchanged"
    );
    assert_eq!((fake.calls.get(), fake.pins.get()), (1, 1));
    let mut fake = Fake {
        domain: Some(domain),
        batch: Some(batch()),
        raised: false,
        calls: Cell::new(0),
        pins: Cell::new(0),
    };
    assert_eq!(live_scan_query(&mut fake, &pin, window), Ok((image, false)));
    let mut fake = Fake {
        domain: Some(NativeDomainId::mint()),
        batch: Some(batch()),
        raised: true,
        calls: Cell::new(0),
        pins: Cell::new(0),
    };
    assert_eq!(
        live_scan_query(&mut fake, &pin, window),
        Err(ImageQueryRefusal::Stream),
        "foreign domain refuses through the live route"
    );
}

/// The envelope is an exact charge, recomputed here from the
/// geometry the production function documents — including the
/// three page charges for the deadline wrapper's time-namespace
/// reads (two `read_link` path buffers, one `read_to_string`).
/// Dropping or resizing any term moves the total and fails here,
/// even where measured allocations would still fit underneath.
#[test]
fn absence_query_envelope_exact_charge_includes_timns_reads() {
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING as PAD;
    fn growth<T>(count: usize) -> usize {
        count * 3 * size_of::<T>() + 2 * PAD
    }
    fn tree_node<K, V>() -> usize {
        11 * (size_of::<K>() + size_of::<V>()) + 15 * size_of::<usize>() + PAD
    }
    let (keys, target, sides) = (1usize, 1024usize, 30usize);
    let maps = growth::<u8>(ABSENCE_MAPS_BYTES)
        + growth::<p11scope_manifest::maps::MapEntry>(ABSENCE_MAPS_ROWS)
        + ABSENCE_MAPS_BYTES
        + ABSENCE_MAPS_ROWS * PAD;
    let ranges = ABSENCE_MAPS_ROWS * 6 * size_of::<MapRange>() + 6 * PAD;
    let watched = keys * size_of::<p11scope_manifest::maps::ObjectKey>() + PAD + target;
    let readback = sides
        * (4 * size_of::<super::super::StaticEndpoint>()
            + tree_node::<super::super::StaticEndpoint, ()>())
        + 4 * PAD
        + growth::<p11scope_ebpf_common::SlotSemantics>(crate::kinds::DESCRIPTORS.len());
    let timns_reads = growth::<u8>(4096) + growth::<u8>(4096) + growth::<u8>(4096);
    let native = timns_reads
        + growth::<u64>(QUERY_LIMIT)
        + growth::<u64>(1)
        + growth::<u8>(2 * ROW_LEN)
        + tree_node::<u64, ImageIdentity>()
        + tree_node::<u64, ()>()
        + growth::<u8>(4096) * 2
        + growth::<(&'static str, super::super::instance::HookStats)>(
            super::super::instance::INSTANCE_PROGRAMS.len(),
        )
        + super::super::instance::INSTANCE_PROGRAMS.len() * tree_node::<&'static str, ()>();
    let expected = maps + ranges + watched + readback + native;
    assert_eq!(
        absence_query_storage_bytes(keys, target, sides),
        Some(expected),
        "envelope charges every documented term, timns reads included"
    );
}

/// The production deadline wrapper honours a scripted
/// incomparable verdict on any host: no budget is expressed
/// from an unrelated clock origin. The comparable success
/// path is asserted exactly at the injected core (below and
/// in `forwarding_tests`); no assertion here depends on
/// live-clock timing.
#[test]
fn conservative_deadline_wrapper_honours_incomparable_origins() {
    let future = Instant::now() + std::time::Duration::from_secs(60);
    set_comparable_clock_origins_for_test(Some(false));
    let refused = conservative_deadline(future);
    set_comparable_clock_origins_for_test(None);
    assert_eq!(refused.err(), Some(ImageQueryRefusal::Deadline));
}

/// The injected budget core at its exact boundaries: a
/// zero remaining window budgets the bare clock sample, one
/// nanosecond budgets sample + 1, an overflowing sum and an
/// expired window refuse — all against the injected `now`,
/// never the live clock.
#[test]
fn conservative_deadline_with_at_budget_boundaries() {
    use std::time::Duration;
    let now = Instant::now();
    assert_eq!(
        conservative_deadline_with_at(now, true, Some(1_000_000_007), now),
        Ok(1_000_000_007),
        "zero remaining budgets the bare sample"
    );
    assert_eq!(
        conservative_deadline_with_at(
            now + Duration::from_nanos(1),
            true,
            Some(1_000_000_007),
            now,
        ),
        Ok(1_000_000_007 + 1),
        "one nanosecond remaining budgets sample + 1"
    );
    assert_eq!(
        conservative_deadline_with_at(now + Duration::from_secs(1), true, Some(u64::MAX), now,),
        Err(ImageQueryRefusal::Deadline),
        "an overflowing budget sum refuses"
    );
    assert_eq!(
        conservative_deadline_with_at(
            now,
            true,
            Some(1_000_000_007),
            now + Duration::from_nanos(1),
        ),
        Err(ImageQueryRefusal::Deadline),
        "an expired window refuses"
    );
}

/// With no scripted verdict, the comparability sample is the
/// live time-namespace predicate itself. (On a comparable host
/// a hard-coded `true` fallback is behaviourally equivalent;
/// the source pin below is what kills that mutant there.)
#[test]
fn comparable_clock_origins_samples_live_predicate_without_override() {
    set_comparable_clock_origins_for_test(None);
    assert_eq!(
        comparable_clock_origins(),
        super::super::clock_origins_comparable()
    );
}

/// The terminal completion behind `ImageQueryOwner::query`:
/// an echo-matching visits/deadline trip refuses Deadline
/// before the batch is parsed (the trip bytes carry no END
/// row, so a discarded attribution would re-refuse Stream
/// through the batch shape checks); a generic or desynced
/// completion stays Stream; a clean completion parses to the
/// exact batch.
#[test]
fn finish_completed_query_attributes_terminal_trips_before_parsing() {
    use ImageQueryRefusal::{Deadline, Stream};
    // Distinct sentinels for every input: the installed
    // control, the recorded block, the generation argument,
    // the pin count and the requested cookies all differ, so
    // feeding any one in place of another changes the exact
    // typed output.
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
    let done = |failed: u64| QueryControl {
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
        finish_completed_query(done(2), &control, 2, domain, generation, &requested, &[]),
        Err(Deadline),
        "terminal visits trip degrades per item"
    );
    assert_eq!(
        finish_completed_query(done(3), &control, 2, domain, generation, &requested, &[]),
        Err(Deadline),
        "terminal deadline trip degrades per item"
    );
    assert_eq!(
        finish_completed_query(done(1), &control, 2, domain, generation, &requested, &[]),
        Err(Stream),
        "generic failure stays Stream"
    );
    assert_eq!(
        finish_completed_query(
            done(424_242),
            &control,
            2,
            domain,
            generation,
            &requested,
            &[]
        ),
        Err(Stream),
        "unknown failure stays Stream"
    );
    let mut stale = done(3);
    stale.visit_limit = 33_034;
    assert_eq!(
        finish_completed_query(stale, &control, 2, domain, generation, &requested, &[]),
        Err(Stream),
        "desynced echo stays Stream"
    );
    // Clean completion: two READY rows plus the END row
    // parse_batch requires; the whole batch is asserted.
    let clean = QueryControl {
        emitted: 2,
        visits: 54_321,
        ..done(0)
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
    put_u32(&mut bytes, 32, 0);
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
        finish_completed_query(clean, &control, 2, domain, generation, &requested, &bytes),
        Ok(expected()),
        "clean completion parses to the exact batch"
    );
    // The exact lower accept boundary parses to the same batch,
    // and one visit below it refuses before parsing. The
    // far-from-boundary clean case above cannot distinguish
    // `< pins + 1` from `< pins` or `< pins + 2`.
    let boundary = QueryControl {
        emitted: 2,
        visits: 3,
        ..done(0)
    };
    assert_eq!(
        finish_completed_query(
            boundary, &control, 2, domain, generation, &requested, &bytes
        ),
        Ok(expected()),
        "visits == pins + 1 is the exact accept boundary"
    );
    let under = QueryControl {
        emitted: 2,
        visits: 2,
        ..done(0)
    };
    assert_eq!(
        finish_completed_query(under, &control, 2, domain, generation, &requested, &bytes),
        Err(Stream),
        "visits == pins refuses before parsing"
    );
}

/// The control block `ImageQueryOwner::query` installs: an
/// incomparable clock verdict refuses Deadline instead of
/// expressing a budget from an unrelated origin; a comparable
/// verdict installs the exact generation/count/visit fields
/// with the gated deadline budget.
#[test]
fn new_query_control_gates_the_kernel_deadline_on_comparability() {
    use ImageQueryRefusal::Deadline;
    // Injected clock: the constructed deadline is exactly
    // start + window, asserted as a whole struct. A raw-clock
    // sample (gate kept, budget dropped) cannot pass.
    let now = Instant::now();
    let future = now + std::time::Duration::from_secs(3600);
    assert_eq!(
        new_query_control_at(707_007, future, 3_003, false, Some(1_000_000_007), now),
        Err(Deadline),
        "incomparable origins refuse instead of budgeting cross-clock"
    );
    assert_eq!(
        new_query_control_at(707_007, future, 3_003, true, None, now),
        Err(Deadline),
        "missing clock sample refuses"
    );
    assert_eq!(
        new_query_control_at(707_007, future, 3_003, true, Some(1_000_000_007), now),
        Ok(QueryControl {
            generation: 707_007,
            deadline_ns: 1_000_000_007 + 3_600_000_000_000,
            visit_limit: VISIT_LIMIT,
            count: 3_003,
            visits: 0,
            emitted: 0,
            failed: 0,
        }),
        "deadline is exactly the injected start plus the window"
    );
    assert_eq!(
        new_query_control_at(
            707_007,
            future,
            3_003,
            true,
            Some(1_000_000_007),
            future + std::time::Duration::from_secs(1),
        ),
        Err(Deadline),
        "expired window refuses"
    );
    // The live production delegation: its refusal and its
    // timing-independent fields are exact; the deadline value
    // itself is asserted exactly only at the injected core
    // above, never bracketed against the live clock.
    set_comparable_clock_origins_for_test(Some(false));
    let refused = new_query_control(707_007, future, 3_003);
    set_comparable_clock_origins_for_test(None);
    assert_eq!(refused, Err(Deadline));
    set_comparable_clock_origins_for_test(Some(true));
    let control = new_query_control(707_007, future, 3_003);
    set_comparable_clock_origins_for_test(None);
    let control = control.expect("comparable origins budget from the live clock");
    assert_eq!(control.generation, 707_007);
    assert_eq!(control.visit_limit, VISIT_LIMIT);
    assert_eq!(control.count, 3_003);
    assert_eq!((control.visits, control.emitted, control.failed), (0, 0, 0));
}

/// The live scan source's audit step: the session audit's
/// raised flag reaches the bracket unchanged, in
/// budget–custody–audit–budget order; a custody failure or an
/// audit refusal stops before the flag is read.
#[test]
fn live_scan_audit_forwards_the_raised_flag() {
    use ImageQueryRefusal::{Custody, Deadline, Stream};
    fn audit_case(
        unchanged: Result<bool, ImageQueryRefusal>,
        raised: Result<bool, ImageQueryRefusal>,
        budget_fails: bool,
    ) -> (Result<bool, ImageQueryRefusal>, Vec<&'static str>) {
        let log = RefCell::new(Vec::new());
        let outcome = live_scan_audit(
            || {
                log.borrow_mut().push("budget");
                if budget_fails { Err(Deadline) } else { Ok(()) }
            },
            || {
                log.borrow_mut().push("unchanged");
                unchanged
            },
            || {
                log.borrow_mut().push("raised");
                raised
            },
        );
        (outcome, log.into_inner())
    }
    assert_eq!(
        audit_case(Ok(true), Ok(true), false),
        (Ok(true), vec!["budget", "unchanged", "raised", "budget"])
    );
    assert_eq!(
        audit_case(Ok(true), Ok(false), false),
        (Ok(false), vec!["budget", "unchanged", "raised", "budget"])
    );
    assert_eq!(
        audit_case(Ok(false), Ok(true), false),
        (Err(Custody), vec!["budget", "unchanged"])
    );
    assert_eq!(
        audit_case(Err(Stream), Ok(true), false),
        (Err(Stream), vec!["budget", "unchanged"])
    );
    assert_eq!(
        audit_case(Ok(true), Err(Stream), false),
        (Err(Stream), vec!["budget", "unchanged", "raised"])
    );
    assert_eq!(
        audit_case(Ok(true), Ok(true), true),
        (Err(Deadline), vec!["budget"])
    );
}

/// The receipt bracket's after-query extraction: the batch
/// image and the query's raised flag are forwarded exactly;
/// a batch without the cookie refuses UnknownImage.
#[test]
fn receipt_after_image_forwards_the_after_raised_flag() {
    let domain = NativeDomainId::mint();
    let first = ImageIdentity {
        task_cookie: 101_010,
        exec_id: 202_020,
    };
    let image = ImageIdentity {
        task_cookie: 303_030,
        exec_id: 404_040,
    };
    let last = ImageIdentity {
        task_cookie: 505_050,
        exec_id: 606_060,
    };
    let batch = || ImageQueryBatch {
        domain,
        images: BTreeMap::from([(111_111, first), (222_222, image), (333_333, last)]),
    };
    assert_eq!(
        receipt_after_image((batch(), true), 222_222),
        Ok((image, true)),
        "the after-query raise reaches the stale decision unchanged"
    );
    assert_eq!(
        receipt_after_image((batch(), false), 222_222),
        Ok((image, false))
    );
    assert_eq!(
        receipt_after_image((batch(), true), 999_999),
        Err(ReceiptAfterError::UnknownImage)
    );
}

/// The recorded-control lookup behind `run`'s read-error
/// attribution: a readable block is forwarded with its
/// recorded trip cause intact; an unreadable one is absent.
#[test]
fn recorded_control_value_forwards_the_recorded_block() {
    // Whole-struct forwarding: every field of the recorded
    // block is a distinct sentinel, distinct from the
    // installed control's counters.
    let control = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 77_077,
        emitted: 88_088,
        failed: 99_099,
    };
    let tripped = QueryControl {
        generation: 11_011,
        deadline_ns: 22_022,
        visit_limit: 33_033,
        count: 44_044,
        visits: 55_055,
        emitted: 66_066,
        failed: 3,
    };
    assert_eq!(
        recorded_control_value(Ok::<QueryControl, u32>(tripped)),
        Some(tripped),
        "the recorded block forwards whole, cause included"
    );
    assert_eq!(
        trip_refusal_for(Some(&tripped), &control),
        ImageQueryRefusal::Deadline,
        "the recorded cause survives the forwarding"
    );
    assert_eq!(
        recorded_control_value(Err::<QueryControl, u32>(424_242)),
        None
    );
}

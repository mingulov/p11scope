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

/// Production forwarding-glue pins for the seams above.
/// The behavioural tests drive each extracted seam function
/// with a discriminating input; these pins fix the exact
/// remaining forwarding expressions at the production sites
/// a behavioural test cannot reach without a fabricated
/// Session/BPF, so a wrapper that keeps the seam call but
/// discards its flag/attribution value — the F1/F2 bypass
/// class — fails here. Needles are item-scoped and
/// whitespace-squashed; whole-body equality is used wherever
/// the production item is a pure forwarding expression, and
/// over the multi-statement glue bodies (run, query,
/// semantic_receipt_state) whose bindings must reach
/// their uses without any inserted or rebound statement.
#[test]
fn production_forwarding_glue_matches_pinned_bodies() {
    // Layout only: where the formatter breaks a call is not pinned.
    fn squashed(text: &str) -> String {
        text.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .replace("( ", "(")
            .replace(", )", ")")
            .replace(" )", ")")
    }
    fn body(path: &str, item: &str) -> String {
        // A function moved one module down spells one more `super::`.
        squashed(crate::test_support::split_sources::item_inner(path, item))
            .replace("super::super::", "super::")
    }
    fn pinned(path: &str, item: &str, needles: &[&str]) {
        let body = body(path, item);
        for needle in needles {
            assert!(
                body.contains(&squashed(needle)),
                "{item}: production body must contain {needle:?}; body: {body}"
            );
        }
    }
    fn pinned_exact(path: &str, item: &str, expected: &str) {
        assert_eq!(
            body(path, item),
            squashed(expected),
            "{item}: production body must forward exactly"
        );
    }
    fn pinned_tail(path: &str, item: &str, tail: &str) {
        let body = body(path, item);
        assert!(
            body.ends_with(&squashed(tail)),
            "{item}: production body must end with {tail:?}; body: {body}"
        );
    }
    fn pinned_absent(path: &str, item: &str, needle: &str) {
        let body = body(path, item);
        assert!(
            !body.contains(&squashed(needle)),
            "{item}: production body must not contain {needle:?}; body: {body}"
        );
    }
    // run() installs the control and returns its read through
    // read_error_outcome with the live recorded-control
    // reader, whole body: no inserted, rebound or substituted
    // statement anywhere in the body survives.
    pinned_exact(
        "src/attach/image_query.rs",
        "ImageQueryOwner::run",
        "let mut ctl: aya::maps::Array<_, QueryControl> = aya::maps::Array::try_from( ebpf.map_mut(\"IMAGE_QUERY_CTL\") .ok_or(ImageQueryRefusal::Stream)?, ) .map_err(|_| ImageQueryRefusal::Stream)?; ctl.set(0, control, 0) .map_err(|_| ImageQueryRefusal::Stream)?; check_deadline(deadline)?; let fd = ebpf .program(\"p11_image_query\") .ok_or(ImageQueryRefusal::Stream)? .fd() .map_err(|_| ImageQueryRefusal::Stream)?; let link = task_link(fd.as_fd(), pidfd)?; check_deadline(deadline)?; let iterator = super::identity_iter::iter_create(link.as_fd()) .map_err(|_| ImageQueryRefusal::Stream)?; read_error_outcome( read_iterator(iterator.as_fd(), deadline, max_bytes), control, || recorded_control(ebpf), )",
    );
    // The reader forwards the IMAGE_QUERY_CTL lookup value.
    pinned_exact(
        "src/attach/image_query.rs",
        "fn recorded_control",
        "let ctl: aya::maps::Array<_, QueryControl> = aya::maps::Array::try_from(ebpf.map(\"IMAGE_QUERY_CTL\")?).ok()?; recorded_control_value(ctl.get(&0, 0))",
    );
    // query() installs the comparability-gated control,
    // runs it and finishes through the recorded-completion
    // seam, whole body: no inserted, rebound or substituted
    // statement anywhere in the body survives.
    pinned_exact(
        "src/attach/image_query.rs",
        "ImageQueryOwner::query",
        "use aya::maps::{Array, HashMap}; if pins.is_empty() || pins.len() > window.max_rows().min(QUERY_LIMIT) { return Err(ImageQueryRefusal::Capacity); } check_deadline(window.deadline())?; if !crate::pidns::numbering().agrees() { return Err(ImageQueryRefusal::Custody); } let mut requested = Vec::with_capacity(pins.len()); for pin in pins { pin.open_proc_dir() .map_err(|_| ImageQueryRefusal::Custody)?; let pidfd = pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?; let cookie = super::InstanceMaps { ebpf } .cookie(pidfd) .map_err(|_| ImageQueryRefusal::Custody)? .ok_or(ImageQueryRefusal::Unknown)?; if cookie == 0 || cookie > p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT || requested.contains(&cookie) { return Err(ImageQueryRefusal::Stream); } requested.push(cookie); } self.generation = self .generation .checked_add(1) .ok_or(ImageQueryRefusal::Exhausted)?; let generation = self.generation; { let map = ebpf .map_mut(\"IMAGE_QUERY_REQUESTS\") .ok_or(ImageQueryRefusal::Stream)?; let mut requests: HashMap<_, u64, QueryRequest> = HashMap::try_from(map).map_err(|_| ImageQueryRefusal::Stream)?; let old = requests .keys() .collect::<Result<Vec<_>, _>>() .map_err(|_| ImageQueryRefusal::Stream)?; for key in old { requests .remove(&key) .map_err(|_| ImageQueryRefusal::Stream)?; } for (slot, cookie) in requested.iter().enumerate() { requests .insert( cookie, QueryRequest { generation, cookie: *cookie, slot: slot as u64, }, 1, ) .map_err(|_| ImageQueryRefusal::Stream)?; } } let control = new_query_control(generation, window.deadline(), pins.len())?; let mut bytes = Vec::new(); /* Each selected run has exactly one requested cookie. Older kernels * perform one explicitly bounded walk for the complete request set. */ if self.pidfd_selector && pins.len() > 1 { // Batch requests need one END, not one terminal row per link. // The unparameterized walk is bounded on all qualified kernels. bytes = self.run( ebpf, None, &control, window.deadline(), (pins.len() + 1) * ROW_LEN, )?; } else { let selector = if self.pidfd_selector { Some(pins[0].pidfd().map_err(|_| ImageQueryRefusal::Custody)?) } else { None }; bytes.extend(self.run( ebpf, selector, &control, window.deadline(), (pins.len() + 1) * ROW_LEN, )?); } for (pin, cookie) in pins.iter().zip(&requested) { if pin .original_exited() .map_err(|_| ImageQueryRefusal::Custody)? { return Err(ImageQueryRefusal::Custody); } let after = super::InstanceMaps { ebpf } .cookie(pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?) .map_err(|_| ImageQueryRefusal::Custody)?; if after != Some(*cookie) { return Err(ImageQueryRefusal::Custody); } } check_deadline(window.deadline())?; let ctl: Array<_, QueryControl> = Array::try_from( ebpf.map(\"IMAGE_QUERY_CTL\") .ok_or(ImageQueryRefusal::Stream)?, ) .map_err(|_| ImageQueryRefusal::Stream)?; finish_recorded_query( ctl.get(&0, 0), &control, pins.len(), self.domain, generation, &requested, &bytes, )",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn finish_recorded_query",
        "let done = lookup.map_err(|_| ImageQueryRefusal::Stream)?; finish_completed_query( done, control, pins_len, domain, generation, requested, bytes, )",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn new_query_control",
        "new_query_control_at( generation, deadline, pins_len, comparable_clock_origins(), super::monotonic_ns(), Instant::now(), )",
    );
    for absent in [
        "monotonic_ns",
        "conservative_deadline(window",
        "completed_query_refusal(",
        "parse_batch(",
        "finish_completed_query(",
        "let done",
        "QueryControl {",
        "QueryControl::default",
        "let _ =",
    ] {
        pinned_absent(
            "src/attach/image_query.rs",
            "ImageQueryOwner::query",
            absent,
        );
    }
    // query_images_raised wires the real audit, query and
    // budget steps into bracketed_query and returns its
    // (batch, raised) unchanged.
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::query_images_raised",
        "if !self.policy.wants_instance_hooks() { return Err(ImageQueryRefusal::Policy); } bracketed_query( &mut *self, |session| session.audit_image_continuity_raised(), |session| { session .image_query .as_mut() .ok_or(ImageQueryRefusal::Coverage)? .query(&mut session.ebpf, pins, window) }, |_| check_deadline(window.deadline()), )",
    );
    // The documented one-shot discards discard exactly the
    // flag and nothing else, through the tested one-shot
    // forwarders.
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::query_images",
        "one_shot_batch(self.query_images_raised(pins, window))",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn one_shot_batch",
        "query.map(|(batch, _)| batch)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::audit_image_continuity",
        "one_shot_continuity(self.audit_image_continuity_raised())",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn one_shot_continuity",
        "audit.map(|_| ())",
    );
    // The remaining Session-receiver forwards: the stepped audit
    // gate, the miss totals and the absence envelope inputs all
    // pass through their tested forwarders.
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::audit_image_continuity_step",
        "audit_step_forward(self.policy.wants_instance_hooks(), || { self.instance .audit_step(&self.ebpf, &self.image_coverage, walk) })",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn audit_step_forward",
        "if wants_hooks { step() } else { crate::semantic_capture::HealthStep::Failed }",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::hook_miss_totals",
        "miss_totals_forward(|| self.instance.miss_totals())",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn miss_totals_forward",
        "totals()",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::absence_query_storage_bytes",
        "session_absence_storage( self.instance .watched(object) .map(|watched| watched.maps_keys.len()), self.links.iter().map(|link| link.slots().len()), target_copy, )",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn session_absence_storage",
        "let watched_keys = watched_keys?; let sides = side_lens.try_fold(0usize, |count, len| count.checked_add(len))?; absence_query_storage_bytes(watched_keys, target_copy, sides)",
    );
    // scan_image / prove_image_absence are only the shared
    // preparation forwarder plus their seal forwarder, whole
    // body: no dropped deadline check, extraction or forwarded
    // value survives an inserted or rebound statement. The
    // preparation itself is driven behaviourally below, and
    // the seals construct the source and delegate whole.
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::scan_image",
        "let (proc, watched, domain, file_slot) = live_scan_prepare( self.policy.wants_instance_hooks(), || check_deadline(window.deadline()), || self.instance.watched(object).cloned(), || self.native_domain(), || pin.open_proc_dir(), |watched| watched.file_slot, )?; scan_image_seal( self, pin, proc, watched, window, current_fence, domain, file_slot, original_fence, )",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::prove_image_absence",
        "let (proc, watched, domain, file_slot) = live_scan_prepare( self.policy.wants_instance_hooks(), || check_deadline(window.deadline()), || self.instance.watched(object).cloned(), || self.native_domain(), || pin.open_proc_dir(), |watched| watched.file_slot, )?; prove_image_absence_seal( self, pin, proc, watched, window, current_fence, domain, file_slot, original_fence, )",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn live_scan_prepare",
        "if !wants_hooks { return Err(ImageQueryRefusal::Policy); } budget()?; let watched = watched().ok_or(ImageQueryRefusal::Coverage)?; let domain = domain().ok_or(ImageQueryRefusal::Coverage)?; let proc = proc_dir().map_err(|_| ImageQueryRefusal::Custody)?; budget()?; let file_slot = slot_of(&watched); Ok((proc, watched, domain, file_slot))",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn scan_image_seal",
        "let mut source = LiveImageScan { session, pin, proc, watched, window, current_fence, }; scan_with(&mut source, domain, file_slot, fence)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn prove_image_absence_seal",
        "let mut source = LiveImageScan { session, pin, proc, watched, window, current_fence, }; prove_absence_with(&mut source, domain, file_slot, fence)",
    );
    pinned_exact(
        "src/attach/snapshot.rs",
        "Session::semantic_receipt_readback_stride",
        "use crate::semantic_capture::CurrentReceiptRefusal as Refusal; let map = self.ebpf.map(\"DESCRIPTORS\").ok_or(Refusal::Attachment)?; let descriptors: Array<_, SlotSemantics> = Array::try_from(map).map_err(|_| Refusal::Attachment)?; semantic_receipt_readback_range( self.policy, descriptors.len() as usize, start, len, || deadline.is_none_or(|d| image_query::deadline_open_at(std::time::Instant::now(), d)), |index| descriptors.get(&index, 0).map_err(|_| Refusal::Attachment), )",
    );
    // The raised source layer forwards through the tested
    // audit value and domain forwarders, nothing else.
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::audit_image_continuity_raised",
        "if !self.policy.wants_instance_hooks() { return Err(ImageQueryRefusal::Policy); } audit_raised_value(self.instance.audit(&self.ebpf, &self.image_coverage))",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::native_domain",
        "image_query_domain(self.image_query.as_ref())",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::query_domain",
        "self.native_domain()",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn audit_raised_value",
        "audit.map_err(|_| ImageQueryRefusal::Coverage)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn image_query_domain",
        "owner.map(ImageQueryOwner::domain)",
    );
    // The trait forwarding keeps the raised query's flag.
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::raised_query",
        "self.query_images_raised(pins, window)",
    );
    // The live scan routes query and audit through the
    // extracted seams and returns their flags unchanged.
    pinned_exact(
        "src/attach/image_query.rs",
        "LiveImageScan::query",
        "live_scan_query(self.session, self.pin, self.window)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "LiveImageScan::audit",
        "let window = self.window; let watched = &self.watched; let session = &mut self.session; live_scan_audit( || check_deadline(window.deadline()), || { watched .check_unchanged() .map_err(|_| ImageQueryRefusal::Custody) }, || session.audit_image_continuity_raised(), )",
    );
    // The deadline wrapper samples comparability, whose
    // fallback is the live predicate. The live `now` comparison
    // itself forwards through the injected-now tested predicate,
    // and the iterator keeps both its pre-read and post-read
    // deadline checks.
    pinned_exact(
        "src/attach/image_query.rs",
        "fn deadline_open_at",
        "now < deadline",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn check_deadline",
        "if deadline_open_at(Instant::now(), deadline) { Ok(()) } else { Err(ImageQueryRefusal::Deadline) }",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn conservative_deadline",
        "conservative_deadline_with(deadline, comparable_clock_origins(), super::monotonic_ns())",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn conservative_deadline_with",
        "conservative_deadline_with_at(deadline, comparable, clock, Instant::now())",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn read_iterator",
        "let mut bytes = Vec::new(); let mut buffer = [0u8; 4096]; loop { check_deadline(deadline)?; // SAFETY: live iterator fd and writable bounded byte buffer. let count = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) }; check_deadline(deadline)?; if count < 0 { return Err(ImageQueryRefusal::Stream); } // Includes EAGAIN: incomplete, never retry. if count == 0 { return Ok(bytes); } let count = count as usize; if count > max_bytes.saturating_sub(bytes.len()) { return Err(ImageQueryRefusal::Stream); } bytes.extend_from_slice(&buffer[..count]); }",
    );
    pinned_tail(
        "src/attach/image_query.rs",
        "fn comparable_clock_origins",
        "super::clock_origins_comparable()",
    );
    pinned_absent(
        "src/attach/image_query.rs",
        "fn comparable_clock_origins",
        "|| true",
    );
    // semantic_receipt_state forwards every lane value through
    // a tested forwarder — budget through deadline_open_at, the
    // window/pidfd/epochs through their receipt_* reads, the
    // before image through receipt_before_image, the after
    // query through receipt_after_image into the stale
    // predicate — whole body: attribution, cookie and both
    // refusal mappings are inside the pinned body.
    pinned_exact(
        "src/attach/image_query.rs",
        "fn receipt_before_image",
        "before .image(cookie) .ok_or(crate::semantic_capture::CurrentReceiptRefusal::Epoch)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn receipt_epoch_read",
        "read.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Audit)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn receipt_pidfd",
        "fd.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Custody)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "fn receipt_window",
        "window.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Deadline)",
    );
    pinned_exact(
        "src/attach/snapshot.rs",
        "Session::semantic_receipt_state",
        "use crate::semantic_capture::CurrentReceiptRefusal as Refusal; let budget = || { if image_query::deadline_open_at(std::time::Instant::now(), deadline) { Ok(()) } else { Err(Refusal::Deadline) } }; budget()?; if self.instance_endpoint(slot) != Some(endpoint) { return Err(Refusal::Attachment); } let target = self.semantic_receipt_target(slot)?; let window = image_query::receipt_window(capture::ReadWindow::new(16_384, deadline))?; // before-query raised discarded: it predates both epoch reads // below, and is reflected in the fault cell they seal. let before = self .query_images(&[pin], window) .map_err(semantic_receipt_query_refusal)?; let before_image = image_query::receipt_before_image(&before, image.task_cookie)?; budget()?; let pidfd = image_query::receipt_pidfd(pin.pidfd())?; let first = image_query::receipt_epoch_read( self.instance_maps() .complete_epochs(pidfd, endpoint.file_slot), )?; budget()?; let second = image_query::receipt_epoch_read( self.instance_maps() .complete_epochs(pidfd, endpoint.file_slot), )?; let (after_image, after_raised) = image_query::receipt_after_image( self.query_images_raised(&[pin], window) .map_err(semantic_receipt_query_refusal)?, image.task_cookie, ) .map_err(|_| Refusal::Epoch)?; budget()?; let current_target = self.semantic_receipt_target(slot)?; if self.instance_endpoint(slot) != Some(endpoint) || !Arc::ptr_eq( &target.retirement_lease(), &current_target.retirement_lease(), ) || target.check_unchanged() != Ok(true) { return Err(Refusal::Attachment); } if image_query::receipt_is_stale(&first, &second, before_image, after_image, after_raised) { return Err(Refusal::Epoch); } Ok((after_image, second, current_target))",
    );
    for absent in ["after_raised = false", "(batch, _)", ".map(|"] {
        pinned_absent(
            "src/attach/snapshot.rs",
            "Session::semantic_receipt_state",
            absent,
        );
    }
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

/// No production clock comparison lives outside the injected
/// clock helper, so an inline comparison reintroduced at any
/// site fails here. Inline `#[cfg(test)]` modules are cut
/// first, parentheses are stripped so wrapped forms match the
/// plain needles, and the live sample count is pinned per
/// file, so a comparison through a fresh aliased local fails
/// too (allowlist the sample here, then pin its site).
#[test]
fn no_inline_clock_comparison_outside_deadline_open_at() {
    fn squashed(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }
    fn without_test_mods(text: &str) -> String {
        use syn::spanned::Spanned as _;
        let ast = syn::parse_file(text).expect("production text parses");
        let mut ranges = Vec::new();
        for item in &ast.items {
            let syn::Item::Mod(module) = item else {
                continue;
            };
            let gated = module.attrs.iter().any(|attr| {
                attr.path().is_ident("cfg")
                    && matches!(&attr.meta, syn::Meta::List(list) if list.tokens.to_string() == "test")
            });
            if gated && module.content.is_some() {
                ranges.push(module.span().byte_range());
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for range in ranges {
            out.push_str(&text[cursor..range.start]);
            cursor = range.end;
        }
        out.push_str(&text[cursor..]);
        out
    }
    for (path, helper_count, samples) in [
        ("src/attach/image_query.rs", 1usize, 3usize),
        ("src/attach/snapshot.rs", 0usize, 2usize),
    ] {
        let raw: String = crate::test_support::split_sources::production_chunks(path)
            .iter()
            .map(|chunk| without_test_mods(&chunk.text) + "\n")
            .collect();
        let text = squashed(&raw).replace(['(', ')'], "");
        assert_eq!(text.matches("Instant::now").count(), samples);
        for needle in [
            "Instant::now <",
            "Instant::now <=",
            "Instant::now >",
            "Instant::now >=",
            "Instant::now ==",
            "Instant::now !=",
            "< Instant::now",
            "<= Instant::now",
            "> Instant::now",
            ">= Instant::now",
            "!= Instant::now",
            "now <= deadline",
            "now > deadline",
            "now >= deadline",
            "now == deadline",
            "now != deadline",
            "deadline < now",
            "deadline <= now",
            "deadline > now",
            "deadline >= now",
            "deadline == now",
            "deadline != now",
        ] {
            assert_eq!(text.matches(needle).count(), 0, "{needle} in {path}");
        }
        assert_eq!(text.matches("now < deadline").count(), helper_count);
    }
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

/// One live scan's preparation: the policy gate, both budget
/// checks, the watched clone, the domain, the proc custody
/// and the file slot forward in exactly that order, with
/// every refusal keeping its attribution. A dropped budget
/// check, a zeroed slot or a reordered gate changes the order
/// log, a call count or an exact forwarded value here.
#[test]
fn live_scan_prepare_forwards_in_exact_order() {
    use ImageQueryRefusal::*;
    use std::cell::{Cell, RefCell};
    struct Case {
        wants_hooks: bool,
        budget_fail_at: usize,
        watched: Option<(u32, u32)>,
        domain: Option<NativeDomainId>,
        proc_dir: Result<u32, u32>,
    }
    type PreparedRun = (
        Result<(u32, (u32, u32), NativeDomainId, u32), ImageQueryRefusal>,
        Vec<&'static str>,
    );
    fn run(case: &Case) -> PreparedRun {
        let log = RefCell::new(Vec::new());
        let budgets = Cell::new(0usize);
        let watched = case.watched;
        let domain = case.domain;
        let proc_dir = case.proc_dir;
        let result = live_scan_prepare(
            case.wants_hooks,
            || {
                log.borrow_mut().push("budget");
                budgets.set(budgets.get() + 1);
                if budgets.get() == case.budget_fail_at {
                    Err(Deadline)
                } else {
                    Ok(())
                }
            },
            || {
                log.borrow_mut().push("watched");
                watched
            },
            || {
                log.borrow_mut().push("domain");
                domain
            },
            || {
                log.borrow_mut().push("proc");
                proc_dir
            },
            |watched: &(u32, u32)| {
                log.borrow_mut().push("slot");
                watched.0
            },
        );
        (result, log.into_inner())
    }
    let domain = NativeDomainId::mint();
    let base = || Case {
        wants_hooks: true,
        budget_fail_at: usize::MAX,
        watched: Some((424_242, 111_111)),
        domain: Some(domain),
        proc_dir: Ok(777_777),
    };
    let mut case = base();
    case.wants_hooks = false;
    assert_eq!(
        run(&case),
        (Err(Policy), vec![]),
        "the policy gate refuses first"
    );
    let mut case = base();
    case.budget_fail_at = 1;
    assert_eq!(
        run(&case),
        (Err(Deadline), vec!["budget"]),
        "the first budget check refuses before any custody read"
    );
    let mut case = base();
    case.watched = None;
    assert_eq!(
        run(&case),
        (Err(Coverage), vec!["budget", "watched"]),
        "a missing watched file refuses Coverage"
    );
    let mut case = base();
    case.domain = None;
    assert_eq!(
        run(&case),
        (Err(Coverage), vec!["budget", "watched", "domain"]),
        "a missing domain refuses Coverage"
    );
    let mut case = base();
    case.proc_dir = Err(999);
    assert_eq!(
        run(&case),
        (Err(Custody), vec!["budget", "watched", "domain", "proc"]),
        "a proc custody failure refuses Custody"
    );
    let mut case = base();
    case.budget_fail_at = 2;
    assert_eq!(
        run(&case),
        (
            Err(Deadline),
            vec!["budget", "watched", "domain", "proc", "budget"]
        ),
        "the second budget check refuses after custody"
    );
    assert_eq!(
        run(&base()),
        (
            Ok((777_777, (424_242, 111_111), domain, 424_242)),
            vec!["budget", "watched", "domain", "proc", "budget", "slot"]
        ),
        "every prepared value forwards exactly"
    );
}

/// The receipt before/epoch/pidfd/window reads: values forward
/// exactly, failures refuse with their receipt reason.
#[test]
fn receipt_reads_forward_values_and_refuse_exactly() {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    let domain = NativeDomainId::mint();
    let first = ImageIdentity {
        task_cookie: 111_111,
        exec_id: 1_000_001,
    };
    let second = ImageIdentity {
        task_cookie: 222_222,
        exec_id: 2_000_002,
    };
    let batch = ImageQueryBatch {
        domain,
        images: BTreeMap::from([(111_111, first), (222_222, second)]),
    };
    assert_eq!(receipt_before_image(&batch, 111_111), Ok(first));
    assert_eq!(receipt_before_image(&batch, 222_222), Ok(second));
    assert_eq!(receipt_before_image(&batch, 999_999), Err(Refusal::Epoch));
    let epochs = CompleteEpochs {
        local: 11,
        global: 22,
        fault: 33,
        sticky: 44,
        record_flags: 55,
    };
    assert_eq!(receipt_epoch_read(Ok::<_, u32>(epochs)), Ok(epochs));
    assert_eq!(
        receipt_epoch_read(Err::<CompleteEpochs, u32>(424_242)),
        Err(Refusal::Audit)
    );
    assert_eq!(receipt_pidfd(Ok::<i32, u32>(424_242)), Ok(424_242));
    assert_eq!(receipt_pidfd(Err::<i32, u32>(777)), Err(Refusal::Custody));
    let deadline = Instant::now() + Duration::from_secs(3600);
    let window = receipt_window(Ok::<_, u32>(ReadWindow::new(777, deadline).unwrap())).unwrap();
    assert_eq!(window.max_rows(), 777);
    assert_eq!(window.deadline(), deadline);
    assert_eq!(
        receipt_window(Err::<ReadWindow, u32>(999)).err(),
        Some(Refusal::Deadline)
    );
}

/// The query-refusal attribution the receipt bracket consumes:
/// only Unknown/Unstable degrade to Epoch and only Deadline/
/// Custody keep their names; every other refusal is Audit.
#[test]
fn semantic_receipt_query_refusal_decision_table() {
    use super::super::snapshot::semantic_receipt_query_refusal as map;
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    use ImageQueryRefusal::*;
    assert_eq!(map(Unknown), Refusal::Epoch);
    assert_eq!(map(Unstable), Refusal::Epoch);
    assert_eq!(map(Deadline), Refusal::Deadline);
    assert_eq!(map(Custody), Refusal::Custody);
    for refusal in [
        Policy, Coverage, Capacity, Exhausted, Stream, Empty, Fence, Present,
    ] {
        assert_eq!(
            map(refusal),
            Refusal::Audit,
            "{refusal:?} degrades to Audit"
        );
    }
}

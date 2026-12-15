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
    fn squashed(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }
    fn body(path: &str, item: &str) -> String {
        squashed(crate::test_support::split_sources::item_inner(path, item))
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
    // flag and nothing else.
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::query_images",
        "self.query_images_raised(pins, window) .map(|(batch, _)| batch)",
    );
    pinned_exact(
        "src/attach/image_query.rs",
        "Session::audit_image_continuity",
        "self.audit_image_continuity_raised().map(|_| ())",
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
    // fallback is the live predicate.
    pinned_exact(
        "src/attach/image_query.rs",
        "fn conservative_deadline",
        "conservative_deadline_with(deadline, comparable_clock_origins(), super::monotonic_ns())",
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
    // semantic_receipt_state forwards the after-query flag
    // through receipt_after_image into the stale predicate,
    // whole body: attribution, cookie and both refusal
    // mappings are inside the pinned body.
    pinned_exact(
        "src/attach/snapshot.rs",
        "Session::semantic_receipt_state",
        "use crate::semantic_capture::CurrentReceiptRefusal as Refusal; let budget = || { if std::time::Instant::now() < deadline { Ok(()) } else { Err(Refusal::Deadline) } }; budget()?; if self.instance_endpoint(slot) != Some(endpoint) { return Err(Refusal::Attachment); } let target = self.semantic_receipt_target(slot)?; let window = capture::ReadWindow::new(16_384, deadline).map_err(|_| Refusal::Deadline)?; // before-query raised discarded: it predates both epoch reads // below, and is reflected in the fault cell they seal. let before = self .query_images(&[pin], window) .map_err(semantic_receipt_query_refusal)?; let before_image = before.image(image.task_cookie).ok_or(Refusal::Epoch)?; budget()?; let pidfd = pin.pidfd().map_err(|_| Refusal::Custody)?; let first = self .instance_maps() .complete_epochs(pidfd, endpoint.file_slot) .map_err(|_| Refusal::Audit)?; budget()?; let second = self .instance_maps() .complete_epochs(pidfd, endpoint.file_slot) .map_err(|_| Refusal::Audit)?; let (after_image, after_raised) = image_query::receipt_after_image( self.query_images_raised(&[pin], window) .map_err(semantic_receipt_query_refusal)?, image.task_cookie, ) .map_err(|_| Refusal::Epoch)?; budget()?; let current_target = self.semantic_receipt_target(slot)?; if self.instance_endpoint(slot) != Some(endpoint) || !Arc::ptr_eq( &target.retirement_lease(), &current_target.retirement_lease(), ) || target.check_unchanged() != Ok(true) { return Err(Refusal::Attachment); } if image_query::receipt_is_stale(&first, &second, before_image, after_image, after_raised) { return Err(Refusal::Epoch); } Ok((after_image, second, current_target))",
    );
    for absent in ["after_raised = false", "(batch, _)", ".map(|"] {
        pinned_absent(
            "src/attach/snapshot.rs",
            "Session::semantic_receipt_state",
            absent,
        );
    }
}

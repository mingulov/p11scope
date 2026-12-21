
#[test]
fn quiesced_drain_reads_to_the_positions_observed_at_q() {
    use crate::events::{BoundedRecordSource as _, ScriptedRecords};
    use std::ops::ControlFlow;

    for post_q_write in [false, true] {
        let mut script = ScriptedRecords::events([open_event(1), open_event(2)], usize::MAX);
        let q = script.positions().producer;
        if post_q_write {
            script.push_event(&open_event(3));
        }
        let mut drain = EventDrain::over_test_domain(script, 1);
        let mut seen = 0;
        let (post_q_record, backlog) = crate::events::poll_events_to_position(
            &mut drain,
            q,
            Some(crate::events::TERMINAL_DRAIN_BOUND),
            |_| {
                seen += 1;
                ControlFlow::Continue(())
            },
        )
        .unwrap();
        assert_eq!(seen, 2, "post_q_write={post_q_write}");
        assert_eq!(post_q_record, post_q_write, "post_q_write={post_q_write}");
        assert!(!backlog, "post_q_write={post_q_write}");
        assert_eq!(
            drain.source().remaining(),
            usize::from(post_q_write),
            "post_q_write={post_q_write}"
        );
    }
}

fn discovery_bytes(pid: u32) -> Vec<u8> {
    // SAFETY: repr(C) integer-only wire record, including zeroed reserved bytes.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = u64::from(pid) << 32;
    unsafe {
        std::slice::from_raw_parts(
            (&record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
            std::mem::size_of::<p11scope_ebpf_common::DiscoveryRecord>(),
        )
        .to_vec()
    }
}

#[test]
fn quiesced_discovery_drain_reads_to_the_positions_observed_at_q() {
    use crate::events::{BoundedRecordSource as _, DiscoveryDrain, DiscoveryItem};
    use std::ops::ControlFlow;

    for post_q_write in [false, true] {
        let mut script =
            ScriptedRecords::records([discovery_bytes(11), discovery_bytes(12)], usize::MAX);
        let q = script.positions().producer;
        if post_q_write {
            // Content is unread: the drain stops at Q with this still
            // queued, and only the moved producer position matters.
            script.push_event(&open_event(3));
        }
        let mut drain = DiscoveryDrain::over(script);
        let mut seen = 0;
        let (post_q_record, backlog) = crate::events::poll_discovery_to_position(
            &mut drain,
            q,
            Some(crate::events::TERMINAL_DRAIN_BOUND),
            |item| {
                assert!(matches!(item, DiscoveryItem::Record(_)));
                seen += 1;
                ControlFlow::Continue(())
            },
        )
        .unwrap();
        assert_eq!(seen, 2, "post_q_write={post_q_write}");
        assert_eq!(post_q_record, post_q_write, "post_q_write={post_q_write}");
        assert!(!backlog, "post_q_write={post_q_write}");
        assert_eq!(
            drain.source().remaining(),
            usize::from(post_q_write),
            "post_q_write={post_q_write}"
        );
    }
}

/// A bounded source past its stop: every read fails the way Aya fails
/// when the consumer already stands past the boundary (`crossed`) or the
/// boundary itself is unusable (`!crossed`, a genuine bug).
struct FailingBoundedSource {
    crossed: bool,
}

impl crate::events::RecordSource for FailingBoundedSource {
    fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
        None::<&[u8]>
    }
}

impl crate::events::BoundedRecordSource for FailingBoundedSource {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: 16,
            producer: 16,
            capacity: 4096,
        }
    }
    fn consumer(&self) -> usize {
        16
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<crate::events::BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>> {
        if stop == usize::MAX {
            // Unreachable: names the hidden item type for the always-failing body.
            return Ok(crate::events::BoundedRecord::Item(&[][..]));
        }
        Err(if self.crossed {
            aya::maps::ring_buf::RingBufBoundaryError::BoundaryOutOfRange {
                consumer: 16,
                stop: 8,
                capacity: 4096,
                distance: usize::MAX - 7,
            }
        } else {
            aya::maps::ring_buf::RingBufBoundaryError::InvalidBoundary {
                consumer: 16,
                stop: 9,
                capacity: 4096,
            }
        }
        .into())
    }
}

#[test]
fn bounded_drain_maps_a_crossed_stop_to_post_q_record() {
    use std::ops::ControlFlow;

    for crossed in [true, false] {
        let source = FailingBoundedSource { crossed };
        let mut events_drain = EventDrain::over_test_domain(source, 1);
        let events = crate::events::poll_events_to_position(&mut events_drain, 8, Some(64), |_| {
            ControlFlow::Continue(())
        });
        let source = FailingBoundedSource { crossed };
        let mut discovery_drain = crate::events::DiscoveryDrain::over(source);
        let discovery =
            crate::events::poll_discovery_to_position(&mut discovery_drain, 8, Some(64), |_| {
                ControlFlow::Continue(())
            });
        if crossed {
            // The consumer stands past the stop, so records past Q existed:
            // the post-Q violation, not a drain failure.
            assert_eq!(events.unwrap(), (true, false));
            assert_eq!(discovery.unwrap(), (true, false));
        } else {
            // A misaligned boundary is a bug, never a post-Q write.
            assert!(
                events
                    .unwrap_err()
                    .to_string()
                    .contains("invalid ring buffer boundary")
            );
            assert!(
                discovery
                    .unwrap_err()
                    .to_string()
                    .contains("invalid ring buffer boundary")
            );
        }
    }
}

/// I2: a BUSY (uncommitted) record below the Q stop is the ungated-writer
/// signature: the proven-Q drains must surface it as a named violation,
/// not report clean. The scripted source yields Pending exactly when its
/// queue runs dry below stop, like the ring reader facing BUSY; the stop
/// one record past the script is the producer position Q recorded. The
/// committed record ahead of BUSY still reaches the callback, and the
/// error carries the unread span so nothing is silently lost.
#[test]
fn quiesced_drain_names_a_busy_record_below_q() {
    use crate::events::{BoundedRecordSource as _, DiscoveryDrain, DiscoveryItem};
    use std::ops::ControlFlow;

    let events_script = ScriptedRecords::events([open_event(1)], usize::MAX);
    let events_q = events_script.positions().producer + 8;
    let mut events_drain = EventDrain::over_test_domain(events_script, 1);
    let mut events_seen = 0;
    let events = crate::events::poll_events_to_position(
        &mut events_drain,
        events_q,
        Some(crate::events::TERMINAL_DRAIN_BOUND),
        |_| {
            events_seen += 1;
            ControlFlow::Continue(())
        },
    );
    let discovery_script = ScriptedRecords::records([discovery_bytes(11)], usize::MAX);
    let discovery_q = discovery_script.positions().producer + 8;
    let mut discovery_drain = DiscoveryDrain::over(discovery_script);
    let mut discovery_seen = 0;
    let discovery = crate::events::poll_discovery_to_position(
        &mut discovery_drain,
        discovery_q,
        Some(crate::events::TERMINAL_DRAIN_BOUND),
        |item| {
            assert!(matches!(item, DiscoveryItem::Record(_)));
            discovery_seen += 1;
            ControlFlow::Continue(())
        },
    );
    for (site, result) in [("events", events), ("discovery", discovery)] {
        let message = result.unwrap_err().to_string();
        assert!(
            message.contains("ungated writer before Q"),
            "{site}: expected the named violation, got: {message}"
        );
        assert!(
            message.contains("consumer 8") && message.contains("stop 16"),
            "{site}: the unread span must be accounted, got: {message}"
        );
    }
    assert_eq!(
        events_seen, 1,
        "the committed record ahead of BUSY is still delivered"
    );
    assert_eq!(
        discovery_seen, 1,
        "the committed record ahead of BUSY is still delivered"
    );
}

/// A bounded source standing exactly at its stop that still reports
/// Pending: impossible from the ring reader (it reports Reached first),
/// pinned here so the at-Q boundary keeps its clean meaning.
struct PendingAtStop;

impl crate::events::RecordSource for PendingAtStop {
    fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
        None::<&[u8]>
    }
}

impl crate::events::BoundedRecordSource for PendingAtStop {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: 16,
            producer: 16,
            capacity: 4096,
        }
    }
    fn consumer(&self) -> usize {
        16
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<crate::events::BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>> {
        if stop == usize::MAX {
            // Unreachable: names the hidden item type for the always-pending body.
            return Ok(crate::events::BoundedRecord::Item(&[][..]));
        }
        assert_eq!(stop, 16);
        Ok(crate::events::BoundedRecord::Pending)
    }
}

#[test]
fn quiesced_drain_at_q_pending_stays_clean() {
    use std::ops::ControlFlow;

    let mut events_drain = EventDrain::over_test_domain(PendingAtStop, 1);
    assert_eq!(
        crate::events::poll_events_to_position(&mut events_drain, 16, Some(64), |_| {
            ControlFlow::Continue(())
        })
        .unwrap(),
        (false, false)
    );
    let mut discovery_drain = crate::events::DiscoveryDrain::over(PendingAtStop);
    assert_eq!(
        crate::events::poll_discovery_to_position(&mut discovery_drain, 16, Some(64), |_| {
            ControlFlow::Continue(())
        })
        .unwrap(),
        (false, false)
    );
}

#[test]
fn quiesced_profile_drain_reduces_pre_q_events_and_excludes_post_q_writes() {
    use crate::events::BoundedRecordSource as _;

    let domain = crate::events::EventsDomain::test_standin(7);
    let plan = open_plan();
    let fresh = || {
        (
            semantics::State::for_capture(
                &plan,
                crate::attach::CapturePolicy::Allowlisted,
                domain.clone(),
            ),
            process::Tracker::for_producer(domain.clone(), 16),
        )
    };
    // Baseline: the unbounded drain of the two pre-Q events.
    let (mut base_state, mut base_tracker) = fresh();
    let mut base_drain = EventDrain::over_test_domain(
        ScriptedRecords::events([open_event(1), open_event(2)], usize::MAX),
        1,
    );
    drain_profile_events(
        &mut base_drain,
        &mut base_state,
        &mut base_tracker,
        &Scope::Pid(7),
        None,
    )
    .unwrap();
    let baseline = (
        base_state.sessions().opened,
        base_state.sessions().closed,
        base_state.pending_at_end(),
    );
    for post_q_write in [false, true] {
        let (mut state, mut tracker) = fresh();
        let mut script = ScriptedRecords::events([open_event(1), open_event(2)], usize::MAX);
        let q = script.positions().producer;
        if post_q_write {
            script.push_event(&open_event(3));
        }
        let mut drain = EventDrain::over_test_domain(script, 1);
        let (malformed, post_q_record) = drain_profile_events_to_position(
            &mut drain,
            q,
            &mut state,
            &mut tracker,
            &Scope::Pid(7),
        )
        .unwrap();
        assert_eq!(malformed, 0, "post_q_write={post_q_write}");
        assert_eq!(post_q_record, post_q_write, "post_q_write={post_q_write}");
        // Exactly the pre-Q reduction, with the post-Q write excluded from
        // semantics and left queued.
        assert_eq!(
            (
                state.sessions().opened,
                state.sessions().closed,
                state.pending_at_end()
            ),
            baseline,
            "post_q_write={post_q_write}"
        );
        assert_eq!(
            drain.source().remaining(),
            usize::from(post_q_write),
            "post_q_write={post_q_write}"
        );
    }
}

/// SG-T7B (owner ruling B) regression: an injected post-Q write on either
/// ring, routed exactly as the terminal drains route it, keeps a clean
/// terminal document PARTIAL; the same drain without the write proves
/// the drain and the document is COMPLETE.
#[test]
#[cfg(target_arch = "x86_64")] // the drain proof applies on x86_64 only
fn an_injected_post_q_write_keeps_the_terminal_document_partial() {
    use crate::events::{BoundedRecordSource as _, DiscoveryDrain};
    use std::ops::ControlFlow;

    let domain = crate::events::EventsDomain::test_standin(7);
    let plan = open_plan();
    for (ring, post_q_write) in [
        ("EVENTS", false),
        ("EVENTS", true),
        ("DISCOVERY", false),
        ("DISCOVERY", true),
    ] {
        let mut stop = stop_quiescence_for(StopState::Quiesced { at: Instant::now() });
        if ring == "EVENTS" {
            let mut state = semantics::State::for_capture(
                &plan,
                crate::attach::CapturePolicy::Allowlisted,
                domain.clone(),
            );
            let mut tracker = process::Tracker::for_producer(domain.clone(), 16);
            let mut script = ScriptedRecords::events([open_event(1)], usize::MAX);
            let q = script.positions().producer;
            if post_q_write {
                script.push_event(&open_event(2));
            }
            let mut drain = EventDrain::over_test_domain(script, 1);
            let (_, post_q) = drain_profile_events_to_position(
                &mut drain,
                q,
                &mut state,
                &mut tracker,
                &Scope::Pid(7),
            )
            .unwrap();
            note_post_q_record(&mut stop.post_q_events, ring, post_q);
        } else {
            let mut script = ScriptedRecords::records([discovery_bytes(11)], usize::MAX);
            let q = script.positions().producer;
            if post_q_write {
                // Only the moved producer position matters past Q.
                script.push_event(&open_event(2));
            }
            let mut drain = DiscoveryDrain::over(script);
            let (post_q, backlog) = crate::events::poll_discovery_to_position(
                &mut drain,
                q,
                Some(crate::events::TERMINAL_DRAIN_BOUND),
                |_| ControlFlow::Continue(()),
            )
            .unwrap();
            assert!(!backlog);
            note_post_q_record(&mut stop.post_q_discovery, ring, post_q);
        }
        let mut ev = crate::render::tests::evidence();
        ev.apply_stop_quiescence(stop);
        ev.settle_terminal(true);
        let case = format!("{ring} post_q_write={post_q_write}");
        assert_eq!(ev.drain_proven, !post_q_write, "{case}");
        assert_eq!(
            ev.completeness,
            if post_q_write { "PARTIAL" } else { "COMPLETE" },
            "{case}"
        );
        let value = crate::render::versioned_evidence(&ev);
        let flag = if ring == "EVENTS" {
            "post_q_events"
        } else {
            "post_q_discovery"
        };
        assert_eq!(value["stop_quiescence"][flag], post_q_write, "{case}");
    }
}

/// Only a proven Q starts a terminal drain proof; the post-Q flags are
/// sticky once a ring crossed.
#[test]
fn stop_quiescence_maps_only_a_proven_q_and_keeps_post_q_flags_sticky() {
    use crate::render::QuiescenceState;
    assert_eq!(
        stop_quiescence_for(StopState::Quiesced { at: Instant::now() }).state,
        QuiescenceState::Proven
    );
    assert_eq!(
        stop_quiescence_for(StopState::QuiescenceUnproven {
            waited: Duration::from_secs(5)
        })
        .state,
        QuiescenceState::Unproven
    );
    for state in [StopState::Running, StopState::StopRequested] {
        assert_eq!(
            stop_quiescence_for(state).state,
            QuiescenceState::NotReached
        );
    }
    let mut flag = false;
    note_post_q_record(&mut flag, "EVENTS", true);
    note_post_q_record(&mut flag, "EVENTS", false);
    assert!(flag, "a later clean quantum must not clear the flag");
}
/// Task 3 Stage A privacy: the private entry IP and the continuity stamps
/// travel in every `EVENTS` record but must never reach any rendered output.
/// The tail is dropped at decode; this pins that the trace path, fed whole
/// records with sentinel continuity, renders none of it.
#[test]
fn instance_entry_ip_and_stamps_never_reach_trace_rendering() {
    const IP: u64 = 0x7E5C_A1AB_1E5E_C0DE;
    const EPOCH: u32 = 0x5EC1_7A11;
    const GLOBAL: u32 = 0x6A0B_A15E;
    const FAULT: u32 = 0x7AFF_0FF1;
    let stamp = p11scope_ebpf_common::InstanceStamp {
        epoch: EPOCH,
        global: GLOBAL,
        fault: FAULT,
        file_slot_plus1: 0x3A5D,
        flags: p11scope_ebpf_common::instance::STAMP_VALID,
    };
    let record = p11scope_ebpf_common::EventRecord {
        event: canary_event(),
        continuity: p11scope_ebpf_common::InstanceContinuity {
            entry_ip: IP,
            entry_stamp: stamp,
            return_stamp: stamp,
        },
    };
    let plan = open_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let mut tracer = canary_tracer(&plan);
    let mut malformed_records = 0;
    let mut context = context(plan, []);
    context.out_file = Some(Vec::new());
    context.drain = EventDrain::over_test_domain(
        ScriptedRecords::records([crate::events::record_bytes(&record)], usize::MAX),
        1,
    );
    {
        let mut scheduling = SchedulingAccumulator::default();
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        capture_tick_with(
            &mut context,
            &mut consumers,
            |context: &mut TickContext, _| Ok((true, true, &context.plan)),
            |_| Ok(None),
            |context, consumers| {
                drain_tick(context, consumers).map_err(ObserverFatal::lift_test)?;
                Ok(None)
            },
            |_, consumers| Ok(consumers.state.sessions().opened),
            |_| Ok(()),
        )
        .unwrap();
    }
    assert_eq!(malformed_records, 0);
    assert_eq!(state.sessions().opened, 1, "the record was reduced");
    let rendered = String::from_utf8_lossy(&context.stdout);
    assert!(
        rendered.to_ascii_lowercase().contains(" c_opensession "),
        "the call was rendered"
    );
    // Task 1c: the shared exact-offset canary replaces the ad-hoc word
    // loop, and the mirrored trace file is scanned as its own surface.
    let canary = continuity_canary::ContinuityCanary::from_continuity(&record.continuity);
    canary.assert_clean(&context.stdout, "trace stdout");
    canary.assert_clean(
        context.out_file.as_deref().unwrap_or_default(),
        "trace file",
    );
}

// --- Task 1c Stage A privacy evidence -----------------------------------
// The addendum requires, before activation: (1) an exact-offset canary
// scanner for the entry IP and stamps in the EVENTS tail and
// INSTANCE_START, with must-detect positive controls in public outputs;
// (2) a sentinel regression proving renderers never receive the tail.
// The scanner is the nested `continuity_canary` module below; these tests plant
// recognizable sentinel continuity values through the real capture ->
// reduce -> render path and scan every public surface.
/// The Task 1c exact-offset canary scanner, nested here (rather than in
/// its own file) so the `instance_entry_ip_and_stamps_have_no_rendering_`
/// `consumers` contract keeps its exact four-file user list: this test
/// module is already an allowed reader of the private continuity fields,
/// and no new file gains that power.
///
/// The reusable check behind the Stage A privacy evidence: it takes the
/// ACTUAL private continuity bytes — the `u64` entry IP plus the 16-byte
/// `{epoch, global, fault, file slot, flags}` stamps exactly as laid out
/// in the `EventRecord` tail (`InstanceContinuity`) and in
/// `INSTANCE_START` (`InstanceEntry`) — and searches any public output
/// surface for them.
///
/// Every form a renderer could emit is covered, for full words and for
/// 32-bit halves of the `u64` entry IP:
///
/// - raw bytes: the exact laid-out little-endian sequences — the whole
///   40-byte tail / 24-byte entry, each 16-byte stamp, the 8-byte IP and
///   every 4-byte word;
/// - hex, upper/lower/mixed case (matched case-insensitively), with and
///   without a `0x` prefix (zero-padded forms contain the unpadded
///   needle, so they match too);
/// - decimal.
///
/// The two `u16` stamp fields (file slot, flags) are covered by their
/// rendered forms plus the enclosing 16-byte stamp raw sequence; their
/// bare 2-byte sequences are NOT matched standalone because any two text
/// bytes would match them (a bare `u16` raw match cannot tell a leak
/// from prose).
mod continuity_canary {
    use p11scope_ebpf_common::{InstanceContinuity, InstanceEntry, InstanceStamp};

    const _: () = assert!(size_of::<InstanceContinuity>() == 40);
    const _: () = assert!(size_of::<InstanceEntry>() == 24);
    const _: () = assert!(size_of::<InstanceStamp>() == 16);

    /// The raw bytes of one `repr(C)` Pod value, exactly as laid out.
    pub(crate) fn struct_bytes<T>(value: &T) -> Vec<u8> {
        // SAFETY: the caller passes `repr(C)` Pod shared-transport
        // values only (the same contract `crate::events::record_bytes`
        // relies on); this reads exactly the value's bytes.
        unsafe {
            std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()).to_vec()
        }
    }

    /// One searchable form of one private word: what to look for, and
    /// how to describe a hit. `is_text` needles match
    /// case-insensitively (their bytes are stored lowercase); raw
    /// needles match byte-exact.
    pub(crate) struct Needle {
        pub description: String,
        pub bytes: Vec<u8>,
        pub is_text: bool,
    }

    /// The reusable Stage A continuity check, built from the actual
    /// private tail/entry structs fed to the capture path under test.
    pub(crate) struct ContinuityCanary {
        needles: Vec<Needle>,
    }

    impl ContinuityCanary {
        /// The scanner for an `EVENTS`-tail layout: entry IP plus the
        /// entry and return stamps.
        pub(crate) fn from_continuity(continuity: &InstanceContinuity) -> Self {
            let mut words: Vec<(String, u64, usize)> = Vec::new();
            push_u64(&mut words, "entry_ip", continuity.entry_ip);
            push_stamp(&mut words, "entry_stamp", &continuity.entry_stamp);
            push_stamp(&mut words, "return_stamp", &continuity.return_stamp);
            let mut raw: Vec<(String, Vec<u8>)> = vec![
                (
                    "the 40-byte EVENTS tail as laid out".to_string(),
                    struct_bytes(continuity),
                ),
                (
                    "the 16-byte entry stamp as laid out".to_string(),
                    struct_bytes(&continuity.entry_stamp),
                ),
                (
                    "the 16-byte return stamp as laid out".to_string(),
                    struct_bytes(&continuity.return_stamp),
                ),
            ];
            raw.push((
                "the 8-byte entry IP as laid out".to_string(),
                continuity.entry_ip.to_le_bytes().to_vec(),
            ));
            Self::build(words, raw)
        }

        /// The scanner for an `INSTANCE_START`-value layout: entry IP
        /// plus the single entry stamp.
        pub(crate) fn from_entry(entry: &InstanceEntry) -> Self {
            let mut words: Vec<(String, u64, usize)> = Vec::new();
            push_u64(&mut words, "entry_ip", entry.entry_ip);
            push_stamp(&mut words, "entry_stamp", &entry.entry_stamp);
            let raw: Vec<(String, Vec<u8>)> = vec![
                (
                    "the 24-byte INSTANCE_START value as laid out".to_string(),
                    struct_bytes(entry),
                ),
                (
                    "the 16-byte entry stamp as laid out".to_string(),
                    struct_bytes(&entry.entry_stamp),
                ),
                (
                    "the 8-byte entry IP as laid out".to_string(),
                    entry.entry_ip.to_le_bytes().to_vec(),
                ),
            ];
            Self::build(words, raw)
        }

        fn build(words: Vec<(String, u64, usize)>, raw: Vec<(String, Vec<u8>)>) -> Self {
            let mut needles: Vec<Needle> = Vec::new();
            for (name, value, width) in &words {
                // Rendered forms for every word, whatever its width.
                for (form, text) in [
                    ("hex", format!("{value:x}")),
                    ("0x-prefixed hex", format!("0x{value:x}")),
                    ("decimal", value.to_string()),
                ] {
                    push_needle(
                        &mut needles,
                        format!("{name} {form} {text}"),
                        text.into_bytes(),
                        true,
                    );
                }
                // Raw little-endian bytes for 4- and 8-byte words only;
                // see the module docs for why bare 2-byte matches are
                // excluded.
                if *width == 8 {
                    push_needle(
                        &mut needles,
                        format!("{name} raw LE bytes"),
                        value.to_le_bytes().to_vec(),
                        false,
                    );
                } else if *width == 4 {
                    push_needle(
                        &mut needles,
                        format!("{name} raw LE bytes"),
                        (*value as u32).to_le_bytes().to_vec(),
                        false,
                    );
                }
            }
            for (description, bytes) in raw {
                push_needle(&mut needles, description, bytes, false);
            }
            Self { needles }
        }

        /// Every searchable form, for must-detect positive controls:
        /// plant each into a public output and assert [`Self::hits_in`]
        /// flags it. Text needles are stored lowercase; uppercasing them
        /// before planting must still flag (case-insensitive match).
        pub(crate) fn needles(&self) -> &[Needle] {
            &self.needles
        }

        /// Descriptions of every canary form found in `output`; empty
        /// when the surface is clean.
        pub(crate) fn hits_in(&self, output: &[u8]) -> Vec<String> {
            let lowered = output.to_ascii_lowercase();
            let mut hits = Vec::new();
            for needle in &self.needles {
                let haystack = if needle.is_text { &lowered } else { output };
                if haystack
                    .windows(needle.bytes.len())
                    .any(|window| window == needle.bytes.as_slice())
                {
                    hits.push(needle.description.clone());
                }
            }
            hits
        }

        /// Panics when `output` carries any canary form, naming the
        /// surface and the first hits; passes silently when clean.
        pub(crate) fn assert_clean(&self, output: &[u8], surface: &str) {
            let hits = self.hits_in(output);
            assert!(
                hits.is_empty(),
                "Stage A privacy: {surface} leaked {} continuity canary form(s): {}",
                hits.len(),
                hits.iter().take(5).cloned().collect::<Vec<_>>().join("; "),
            );
        }
    }

    /// One `u64` word plus its 32-bit halves.
    fn push_u64(words: &mut Vec<(String, u64, usize)>, name: &str, value: u64) {
        words.push((name.to_string(), value, 8));
        words.push((format!("{name} high half"), value >> 32, 4));
        words.push((format!("{name} low half"), value & 0xffff_ffff, 4));
    }

    /// One 16-byte `{epoch, global, fault, file slot, flags}` stamp.
    fn push_stamp(words: &mut Vec<(String, u64, usize)>, name: &str, stamp: &InstanceStamp) {
        words.push((format!("{name} epoch"), u64::from(stamp.epoch), 4));
        words.push((format!("{name} global"), u64::from(stamp.global), 4));
        words.push((format!("{name} fault"), u64::from(stamp.fault), 4));
        words.push((
            format!("{name} file slot"),
            u64::from(stamp.file_slot_plus1),
            2,
        ));
        words.push((format!("{name} flags"), u64::from(stamp.flags), 2));
    }

    /// Adds a needle unless an identical one is already present (the
    /// entry and return stamps share flag values, for example).
    fn push_needle(needles: &mut Vec<Needle>, description: String, bytes: Vec<u8>, is_text: bool) {
        if needles
            .iter()
            .any(|needle| needle.bytes == bytes && needle.is_text == is_text)
        {
            return;
        }
        needles.push(Needle {
            description,
            bytes,
            is_text,
        });
    }
}

use continuity_canary::{ContinuityCanary, struct_bytes};

// Public canary input is fixed, independently of the observer's clock/PID.
// The scripted EVENTS domain supplies CALL history, not native PID authority.
const CANARY_PID: u32 = 4242;
const CANARY_MONO_NS: u64 = 1100;

fn canary_event() -> Event {
    Event {
        ts_ns: CANARY_MONO_NS,
        pid_tgid: u64::from(CANARY_PID) << 32,
        ..open_event(11)
    }
}

fn canary_tracer(plan: &crate::plan::AttachPlan) -> trace::Tracer {
    trace::tracer_with_test_wall_anchor(plan, CANARY_MONO_NS, 0)
}

/// Sentinel entry IP, shared with the trace-only test above.
const CANARY_IP: u64 = 0x7E5C_A1AB_1E5E_C0DE;

fn canary_entry_stamp() -> p11scope_ebpf_common::InstanceStamp {
    p11scope_ebpf_common::InstanceStamp {
        epoch: 0x5EC1_7A11,
        global: 0x6A0B_A15E,
        fault: 0x7AFF_0FF1,
        file_slot_plus1: 0x3A5D,
        flags: p11scope_ebpf_common::instance::STAMP_VALID,
    }
}

/// A deliberately DIFFERENT return stamp (a mid-call mutation is
/// realistic) so the scanner's return-stamp forms get distinct values.
fn canary_return_stamp() -> p11scope_ebpf_common::InstanceStamp {
    p11scope_ebpf_common::InstanceStamp {
        epoch: 0x9A2B_44D1,
        global: 0xB3C5_55E2,
        fault: 0xC4D6_66F3,
        file_slot_plus1: 0x5B7E,
        flags: p11scope_ebpf_common::instance::STAMP_VALID,
    }
}

fn canary_continuity() -> p11scope_ebpf_common::InstanceContinuity {
    p11scope_ebpf_common::InstanceContinuity {
        entry_ip: CANARY_IP,
        entry_stamp: canary_entry_stamp(),
        return_stamp: canary_return_stamp(),
    }
}

fn canary_record() -> p11scope_ebpf_common::EventRecord {
    p11scope_ebpf_common::EventRecord {
        event: canary_event(),
        continuity: canary_continuity(),
    }
}

struct TraceDrive {
    state: semantics::State,
    stdout: Vec<u8>,
    out_file: Vec<u8>,
    malformed: u64,
    scheduling: SchedulingAccumulator,
    raw_calls: u64,
}

/// The real trace capture -> reduce path, fed whole sentinel records.
fn drive_trace_capture(record: &[u8]) -> TraceDrive {
    let plan = open_plan();
    let mut state = semantics::State::new(&plan);
    let mut tracker = tracker();
    let mut tracer = canary_tracer(&plan);
    let mut malformed_records = 0;
    let mut context = context(plan, []);
    context.out_file = Some(Vec::new());
    context.drain =
        EventDrain::over_test_domain(ScriptedRecords::records([record.to_vec()], usize::MAX), 1);
    let mut scheduling = SchedulingAccumulator::default();
    {
        let mut consumers = CaptureConsumers {
            state: &mut state,
            tracker: &mut tracker,
            tracer: Some(&mut tracer),
            malformed_records: &mut malformed_records,
            scheduling: &mut scheduling,
            stop_quiescence: Default::default(),
        };
        capture_tick_with(
            &mut context,
            &mut consumers,
            |context: &mut TickContext, _| Ok((true, true, &context.plan)),
            |_| Ok(None),
            |context, consumers| {
                drain_tick(context, consumers).map_err(ObserverFatal::lift_test)?;
                Ok(None)
            },
            |_, consumers| Ok(consumers.state.sessions().opened),
            |_| Ok(()),
        )
        .unwrap();
    }
    let raw_calls = tracer.raw_calls();
    TraceDrive {
        state,
        stdout: context.stdout,
        out_file: context.out_file.unwrap_or_default(),
        malformed: malformed_records,
        scheduling,
        raw_calls,
    }
}

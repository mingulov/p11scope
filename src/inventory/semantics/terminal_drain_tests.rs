//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics.rs
//! Drained batches reach `on_batch` before H0 stops: a legitimately
//! drained last return still completes under ordinary adjudication,
//! never behind Stopped.
use super::*;
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::instances::{
    CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route, RouterLimits,
    StableObservation,
};
use crate::semantic_capture::RoutedCall;
use p11scope_ebpf_common::instance::STAMP_VALID;
use p11scope_ebpf_common::{Event, InstanceStamp};

#[test]
fn owner_terminal_unproved_result_retains_the_complete_owner() {
    struct Owner(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for Owner {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    release_terminal_owner(Box::new(Owner(Arc::clone(&drops))), Ok(())).unwrap();
    assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
    let original = Arc::downgrade(&drops);
    let error = release_terminal_owner(
        Box::new(Owner(Arc::clone(&drops))),
        Err(crate::attach::CleanupInterrupted.into()),
    )
    .unwrap_err();
    assert!(error.is::<crate::attach::CleanupInterrupted>());
    assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
    drop(drops);
    assert!(
        original.upgrade().is_some(),
        "the original complete owner remains retained for exit"
    );
}

fn router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
    let mut router = InstanceRouter::new(domain, RouterLimits::default());
    let ranges = (0..count)
        .map(|n| {
            let base = 0x7000_0000 + n as u64 * 0x10000;
            MapRange::new(base, base + 0x3000, 0, true)
        })
        .collect();
    router.observe_legacy(StableObservation {
        file_slot: 0,
        reading: EpochReading {
            cookie: 71,
            local: 1,
            global: 0,
            fault: 0,
            record_flags: 0,
            sticky: 0,
        },
        ranges,
        fence: 0,
    });
    (0..count)
        .map(|n| {
            let stamp = InstanceStamp {
                epoch: 1,
                file_slot_plus1: 1,
                flags: STAMP_VALID,
                ..InstanceStamp::default()
            };
            match router.route(CallFacts {
                token: n as u64 + 1,
                domain,
                image: ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
                entry: stamp,
                ret: stamp,
                ip: EntryIp::new(0x7000_0000 + n as u64 * 0x10000 + 0x1000),
                attached_offset: Some(0x1000),
            }) {
                Route::Joined(id) => id,
                other => panic!("fixture must route a real instance: {other:?}"),
            }
        })
        .collect()
}

/// One drained batch script: an empty quantum or a real Joined last
/// return with a timeline token.
enum BatchScript {
    Empty,
    LastReturn,
}

struct OrderIo {
    domain: NativeDomainId,
    quiesce_after: usize,
    services: usize,
    positions: [(usize, usize); 2],
    scripts: Vec<BatchScript>,
    committed: Vec<u64>,
    joined_tokens: Vec<Option<u64>>,
    finish_calls: usize,
}

impl OrderIo {
    fn new(domain: NativeDomainId) -> Self {
        Self {
            domain,
            quiesce_after: 0,
            services: 0,
            positions: [(0, 0), (0, 0)],
            scripts: Vec::new(),
            committed: Vec::new(),
            joined_tokens: Vec::new(),
            finish_calls: 0,
        }
    }

    fn batch(&self, marker: u64, script: &BatchScript) -> SemanticBatch {
        match script {
            BatchScript::Empty => SemanticBatch::scripted(self.domain, Vec::new(), marker),
            BatchScript::LastReturn => {
                let r0 = router_ids(self.domain, 1)[0];
                let stamp = InstanceStamp {
                    epoch: 1,
                    file_slot_plus1: 1,
                    flags: STAMP_VALID,
                    ..InstanceStamp::default()
                };
                let routed = RoutedCall::scripted(
                    self.domain,
                    crate::events::DecodedEventRecord {
                        joint_resource: None,
                        base: crate::semantic_capture::event_record_with_routing(
                            Event {
                                slot: 0,
                                image: ImageIdentity {
                                    task_cookie: 71,
                                    exec_id: 0,
                                },
                                ..Default::default()
                            },
                            stamp,
                            0x2200,
                        ),
                        object: None,
                    },
                    Route::Joined(r0),
                    Some(Endpoint {
                        object: PinnedObjectId(0),
                        file_slot: 0,
                        offset: 0x1200,
                    }),
                    Some(7),
                );
                SemanticBatch::from_tick_report(
                    self.domain,
                    TickReport::scripted(vec![TickOutcome::Call(routed)], Vec::new()),
                    Vec::new(),
                    marker,
                )
                .unwrap()
            }
        }
    }
}

impl CommittingDrainBackend for OrderIo {
    fn request_stop(&mut self) {}

    fn quiescent(&mut self) -> bool {
        self.services >= self.quiesce_after
    }

    fn has_pending_evidence(&mut self) -> bool {
        false
    }

    fn service_and_commit(&mut self) -> Result<bool, SemanticRefusal> {
        self.services += 1;
        if self.scripts.is_empty() {
            return Ok(false);
        }
        let marker = self.services as u64;
        let script = self.scripts.remove(0);
        let batch = self.batch(marker, &script);
        self.committed.push(batch.observed_ns());
        let (outcomes, _, _) = batch.into_parts();
        for outcome in outcomes {
            if let TickOutcome::Call(call) = outcome {
                self.joined_tokens.push(call.token());
            }
        }
        Ok(true)
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        Some(self.positions)
    }

    fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
        LaneDrainOutcome::default()
    }

    fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
        LaneDrainOutcome::default()
    }
}

impl OrderIo {
    fn finish_h0(&mut self) -> SemanticBatch {
        self.finish_calls += 1;
        SemanticBatch::scripted(self.domain, Vec::new(), u64::MAX)
    }
}

fn test_clock(ticks: Vec<Duration>) -> impl FnMut() -> Instant {
    let start = Instant::now();
    let mut at = 0;
    move || {
        let step = ticks
            .get(at)
            .copied()
            .unwrap_or(Duration::from_secs(3600 * 24 * 365));
        at += 1;
        start + step
    }
}

#[test]
fn stop_orders_drained_last_return_before_finish() {
    let domain = NativeDomainId::mint();
    let mut io = OrderIo::new(domain);
    io.quiesce_after = 2;
    io.scripts = vec![BatchScript::LastReturn, BatchScript::Empty];
    let summary = run_committing_drain(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        test_clock(vec![Duration::ZERO; 4]),
    );
    // H0 stops once, after every committed drained batch, and its
    // terminal batch finalizes separately, never ahead of drained calls.
    let finish = io.finish_h0();
    let mut markers = io.committed.clone();
    markers.push(finish.observed_ns());
    assert_eq!(markers, vec![1, 2, u64::MAX]);
    assert_eq!(io.finish_calls, 1, "H0 stops exactly once, last");
    assert_eq!(
        io.joined_tokens,
        vec![Some(7)],
        "the drained last return arrives before the Finish batch"
    );
    assert!(summary.final_drain);
}

#[test]
fn drain_phases_deliver_batches_without_finishing_h0() {
    let domain = NativeDomainId::mint();
    let mut io = OrderIo::new(domain);
    io.quiesce_after = 2;
    io.scripts = vec![BatchScript::LastReturn, BatchScript::Empty];
    let summary = run_committing_drain(
        &mut io,
        Duration::from_secs(5),
        16,
        1024,
        test_clock(vec![Duration::ZERO; 4]),
    );
    assert_eq!(io.committed, vec![1, 2]);
    assert_eq!(io.finish_calls, 0, "drain phases never stop H0");
    assert!(summary.quiesced);
    assert!(summary.final_drain);
}

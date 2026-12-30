//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The capture over a made-up machine ([`crate::inventory::world`]): the real
//! book, reader of the counters and reader of the records, with the maps and
//! the ring of that machine.

use super::super::activation::InventoryDiscoveryService;
use super::*;
use crate::discovery::native_binding::{BoundImage, NativeIdentity};
use crate::inventory::world::{ENDPOINTS, Moment, World};
use crate::inventory_capture::CaptureLane;

type Pin = (u32, u64);
/// As the smallest limit of callers times libraries in use.
const PAIRS: usize = 4096;

pub(crate) struct WorldLane {
    world: World,
    book: CaptureBook,
    active: bool,
    closed: bool,
}

/// The kernel's side of one reading.
struct Kernel<'a>(&'a World);

impl CallerUseIo for Kernel<'_> {
    fn next_key(&mut self, after: Option<&CallerObjectKey>) -> Result<Option<CallerObjectKey>> {
        Ok(self.0.next_row(after))
    }

    fn lookup(&mut self, key: &CallerObjectKey) -> Result<Option<CallerObjectUse>> {
        Ok(self.0.row(key))
    }
}

impl WitnessSource for Kernel<'_> {
    fn health(&mut self, _: Instant) -> CaptureHealth {
        CaptureHealth {
            caller_evidence: Some([0; 4]),
            caller_control: Some(ImageIdentityControl::default()),
            usage_evidence: Some([0; 3]),
            evidence: Some([0; 9]),
            discovery_counters: Some([self.0.lost_records(), 0, 0, 0, 0]),
            owner: Some(ThreadOwnerControl::default()),
            ..CaptureHealth::default()
        }
    }

    /// Nobody writes to the library files of this world.
    fn recheck_files(&mut self, _: &mut CaptureBook, _: &mut WitnessBatch, _: Instant) {}

    fn read_rows(&mut self, book: &mut CaptureBook, batch: &mut WitnessBatch, window: ReadWindow) {
        read_rows_from_with(self, book, batch, window, ENDPOINTS);
    }
}

impl WorldLane {
    pub(crate) fn new(world: World) -> Self {
        let endpoints = u64::from(ENDPOINTS);
        let budget = InventoryBudget::new(endpoints, 8 * endpoints).expect("eight bytes for each");
        let scope = HeldCaptureScope::System;
        Self {
            world,
            book: CaptureBook::new_scoped(budget, PAIRS, scope, monotonic_ns()),
            active: false,
            closed: false,
        }
    }

    fn attach(&mut self, endpoint: AttachEndpoint, targets: &dyn CaptureTargets) {
        let target = targets.target(endpoint.object).expect("its file is held");
        let (id, object) = (endpoint.id.0, endpoint.object);
        self.book.published.insert(id, object);
        self.world.hook(id, object.index(), target.path());
        self.book.attached.insert(id);
    }
}

impl NativeIdentity<Pin> for WorldLane {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &Pin) -> CookieQuery {
        if domain != self.book.domain {
            return CookieQuery::Unavailable("another domain".into());
        }
        let ended = || Ok(self.world.ended(pin));
        query_cookie_with(domain, ended, |cookie| {
            let ticket = self.world.ticket(pin.0);
            *cookie = ticket.ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
            Ok(())
        })
    }
}

impl CaptureLane<Pin> for WorldLane {
    fn backend(&self) -> crate::attach::AttachWay {
        crate::attach::AttachWay::singles()
    }

    fn domain(&self) -> NativeDomainId {
        self.book.domain
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.book.scope_coverage()
    }

    fn extend(
        &mut self,
        mut delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        let mut receipt = ExtendReceipt {
            custody: Some(self.book.custody()),
            ..ExtendReceipt::default()
        };
        if !std::mem::replace(&mut self.active, true) {
            self.world.record_starts_and_ends();
            receipt.activated_roots = true;
            receipt.exec_coverage = Some(ExecCoverage {
                domain: self.book.domain,
                start_ns: monotonic_ns(),
            });
        }
        let now = delta.endpoints.len().min(window.max_entries());
        defer(&mut receipt, &delta.endpoints.split_off(now));
        for endpoint in delta.endpoints {
            if self.book.knows(endpoint.id.0) {
                receipt.known.push(endpoint.id);
                continue;
            }
            let world = self.world.clone();
            world.asks(Moment::Hooked, || self.attach(endpoint, targets));
            receipt.attached.push(AttachedEndpoint {
                id: endpoint.id,
                object: endpoint.object,
                at_ns: monotonic_ns(),
            });
        }
        receipt
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        let world = &self.world;
        let book = &mut self.book;
        world.asks(Moment::ReadRecords, || {
            service_with(book, window, |max, _, dispatch| {
                if world.late() {
                    return (Ok(InventoryDiscoveryService::default()), true, None);
                }
                let mut read = 0;
                while read < max
                    && let Some(record) = world.take_record()
                {
                    dispatch(record).expect("a record is taken as it is");
                    read += 1;
                }
                let service = InventoryDiscoveryService {
                    record_bound_reached: read == max,
                    ..InventoryDiscoveryService::default()
                };
                (Ok(service), false, None)
            })
        })
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        let phase = match (self.book.stopping, self.closed) {
            (false, _) => CapturePhase::Active,
            (true, false) => CapturePhase::Retiring,
            (true, true) => CapturePhase::Retired,
        };
        let world = &self.world;
        let book = &mut self.book;
        world.asks(Moment::ReadCounters, || {
            read_witnesses_of(Some(&mut Kernel(world)), book, phase, window)
        })
    }

    fn begin_stop(&mut self) {
        self.book.stopping = true;
        self.book.cursor.restart_terminal_traversals();
    }

    fn poll_retirement(&mut self, _: Instant) -> Result<bool> {
        self.world.unhook();
        self.closed = true;
        Ok(true)
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        let links = self.book.attached.len() + 2;
        self.closed.then(|| CleanupSummary {
            attempted: links,
            closed: links,
            failures: Vec::new(),
            retained_links: 0,
            info_teardown_unproven: false,
            info_scrub_error: None,
        })
    }

    fn detach_completed(&self) -> bool {
        self.closed
    }
}

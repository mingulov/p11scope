//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs

use super::*;
use scopekit_procfs::maps_read::{read_settled_maps, settled_or_refused};

/// The session audit's raised verdict, forwarded exactly: a
/// readable audit keeps its raised flag; any audit error refuses
/// Coverage.
pub(super) fn audit_raised_value<E>(audit: Result<bool, E>) -> Result<bool, ImageQueryRefusal> {
    audit.map_err(|_| ImageQueryRefusal::Coverage)
}

/// The retained image-query owner's domain, forwarded exactly.
pub(super) fn image_query_domain(owner: Option<&ImageQueryOwner>) -> Option<NativeDomainId> {
    owner.map(ImageQueryOwner::domain)
}

/// The one-shot continuity discard: the raised flag is dropped
/// exactly here, in a tested forwarder; the refusal is forwarded.
pub(super) fn one_shot_continuity(
    audit: Result<bool, ImageQueryRefusal>,
) -> Result<(), ImageQueryRefusal> {
    audit.map(|_| ())
}

/// The one-shot query discard: the raised flag is dropped exactly
/// here, in a tested forwarder; batch and refusal forward exactly.
pub(super) fn one_shot_batch(
    query: Result<(ImageQueryBatch, bool), ImageQueryRefusal>,
) -> Result<ImageQueryBatch, ImageQueryRefusal> {
    query.map(|(batch, _)| batch)
}

/// The stepped-audit policy gate: without instance hooks the step
/// is Failed and the native read never runs; otherwise the
/// step's verdict forwards exactly.
pub(super) fn audit_step_forward(
    wants_hooks: bool,
    step: impl FnOnce() -> crate::semantic_capture::HealthStep,
) -> crate::semantic_capture::HealthStep {
    if wants_hooks {
        step()
    } else {
        crate::semantic_capture::HealthStep::Failed
    }
}

/// Hook-miss totals, forwarded exactly through this tested seam.
pub(super) fn miss_totals_forward(totals: impl FnOnce() -> (u64, u64)) -> (u64, u64) {
    totals()
}

/// The Session absence-envelope inputs: the watched key count,
/// the checked sum of per-link slot counts and the target copy
/// reach the envelope function unchanged; a missing watched file
/// or an overflowing side sum refuses (None) exactly.
pub(super) fn session_absence_storage(
    watched_keys: Option<usize>,
    mut side_lens: impl Iterator<Item = usize>,
    target_copy: usize,
) -> Option<usize> {
    let watched_keys = watched_keys?;
    let sides = side_lens.try_fold(0usize, |count, len| count.checked_add(len))?;
    absence_query_storage_bytes(watched_keys, target_copy, sides)
}

/// One live scan's preparation, shared by the positive and
/// absence seals: the policy gate first, then the budget, the
/// watched clone, the domain and the proc custody in that
/// order, then the budget again, with the file slot read from
/// the watched clone exactly. Every forwarded value passes
/// through this forwarder unchanged.
pub(super) fn live_scan_prepare<W, P, E>(
    wants_hooks: bool,
    mut budget: impl FnMut() -> Result<(), ImageQueryRefusal>,
    watched: impl FnOnce() -> Option<W>,
    domain: impl FnOnce() -> Option<NativeDomainId>,
    proc_dir: impl FnOnce() -> Result<P, E>,
    slot_of: impl FnOnce(&W) -> u32,
) -> Result<(P, W, NativeDomainId, u32), ImageQueryRefusal> {
    if !wants_hooks {
        return Err(ImageQueryRefusal::Policy);
    }
    budget()?;
    let watched = watched().ok_or(ImageQueryRefusal::Coverage)?;
    let domain = domain().ok_or(ImageQueryRefusal::Coverage)?;
    let proc = proc_dir().map_err(|_| ImageQueryRefusal::Custody)?;
    budget()?;
    let file_slot = slot_of(&watched);
    Ok((proc, watched, domain, file_slot))
}

/// The positive seal over one prepared live scan source: the
/// source is constructed exactly from the prepared parts and
/// the domain, slot and fence forward into the scan bracket.
#[allow(clippy::too_many_arguments)] // One prepared source plus its seal values, forwarded exactly.
pub(super) fn scan_image_seal<'a, F: Fn() -> u64>(
    session: &'a mut super::super::Session,
    pin: &'a crate::process::PidPin,
    proc: crate::process::ProcPin<'a>,
    watched: super::super::WatchedFile,
    window: ReadWindow,
    current_fence: F,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageScanProof, ImageQueryRefusal> {
    let mut source = LiveImageScan {
        session,
        pin,
        proc,
        watched,
        window,
        current_fence,
    };
    scan_with(&mut source, domain, file_slot, fence)
}

/// The absence seal over one prepared live scan source: the
/// source is constructed exactly from the prepared parts and
/// the domain, slot and fence forward into the absence bracket.
#[allow(clippy::too_many_arguments)] // One prepared source plus its seal values, forwarded exactly.
pub(super) fn prove_image_absence_seal<'a, F: Fn() -> u64>(
    session: &'a mut super::super::Session,
    pin: &'a crate::process::PidPin,
    proc: crate::process::ProcPin<'a>,
    watched: super::super::WatchedFile,
    window: ReadWindow,
    current_fence: F,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
    let mut source = LiveImageScan {
        session,
        pin,
        proc,
        watched,
        window,
        current_fence,
    };
    prove_absence_with(&mut source, domain, file_slot, fence)
}

impl super::super::Session {
    /// Read actual retained geometry without cloning WatchedFile or running
    /// a query. The target-copy allowance comes from the same attested pins.
    pub(crate) fn absence_query_storage_bytes(
        &self,
        object: crate::discovery::identity::PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize> {
        session_absence_storage(
            self.proofs
                .instance()
                .watched(object)
                .map(|watched| watched.all_maps_keys().len()),
            self.book.links().iter().map(|link| link.slots().len()),
            target_copy,
        )
    }

    pub(crate) fn native_domain(&self) -> Option<NativeDomainId> {
        image_query_domain(self.proofs.image_query())
    }

    /// Called after collection and before routing each later cached-proof batch.
    /// A failed audit is permanent for this Session; ordinary fault resets
    /// never clear the image failure cell.
    pub(crate) fn audit_image_continuity(&self) -> Result<(), ImageQueryRefusal> {
        one_shot_continuity(self.audit_image_continuity_raised())
    }

    /// [`Self::audit_image_continuity`], reporting whether this audit raised
    /// the fault era for new hook misses: a scan bracket closed by a raising
    /// audit read its epochs before the raise and must retry.
    pub(crate) fn audit_image_continuity_raised(&self) -> Result<bool, ImageQueryRefusal> {
        if !self.setup.policy().wants_instance_hooks() {
            return Err(ImageQueryRefusal::Policy);
        }
        // The ring first, the counters second: see `CheckedEvents`.
        let filled = self
            .events
            .get()
            .map(|drain| crate::events::event_drain_positions(drain).producer);
        let raised = audit_raised_value(
            self.proofs
                .instance()
                .audit(&self.ebpf, self.proofs.image_coverage()),
        )?;
        if let Some(filled) = filled {
            self.proofs
                .instance()
                .checked_events(|ring| ring.note_check(filled, raised));
        }
        Ok(raised)
    }

    /// Check the hooks, again if the check found skipped ones: the calls
    /// behind them count from a check that finds nothing.
    fn check_hooks(&self) -> Option<()> {
        if self.audit_image_continuity_raised().ok()? {
            self.audit_image_continuity_raised().ok()?;
        }
        Some(())
    }

    /// Check the hooks now and say how far the event ring may be read in one
    /// go, given where the calls the reader still holds began. `None` when no
    /// check is possible: whoever routes the calls then finds that out for
    /// itself.
    pub(crate) fn checked_events_end(&self, calls_from: Option<usize>) -> Option<usize> {
        let consumer = crate::events::event_drain_positions(self.events.get()?).consumer;
        self.check_hooks()?;
        self.proofs
            .instance()
            .checked_events(|ring| ring.read_to(consumer, calls_from))
    }

    /// Calls below this ring position were made before skipped hooks that
    /// the reader of the ring has not passed yet.
    pub(crate) fn events_skipped_from(&self) -> Option<usize> {
        self.proofs
            .instance()
            .checked_events(|ring| ring.skipped_from())
            .flatten()
    }

    /// Check the hooks now. Whether every call from before skipped hooks was
    /// read, so that the next one has another past: true once for each skip.
    pub(crate) fn events_reach_skip(&self) -> bool {
        let reached = || {
            let drain = self.events.get()?;
            self.check_hooks()?;
            let at = crate::events::event_drain_positions(drain).consumer;
            self.proofs
                .instance()
                .checked_events(|ring| ring.reach_skip(at))
        };
        reached().unwrap_or(false)
    }

    /// Whether `events_reach_skip` would be true by what the checks so far
    /// have found.
    pub(crate) fn events_stand_at_skip(&self) -> bool {
        let at = self
            .events
            .get()
            .map(|drain| crate::events::event_drain_positions(drain).consumer);
        at.and_then(|at| {
            self.proofs
                .instance()
                .checked_events(|ring| ring.stands_at_skip(at))
        })
        .unwrap_or(false)
    }

    pub(crate) fn events_skip_passed(&self) {
        self.proofs
            .instance()
            .checked_events(|ring| ring.skip_passed());
    }

    /// One step of the cadence's stepped, read-only continuity health
    /// read (at most one native read); see `InstanceTracking::audit_step`.
    pub(crate) fn audit_image_continuity_step(
        &self,
        walk: &mut crate::semantic_capture::HealthWalk,
    ) -> crate::semantic_capture::HealthStep {
        audit_step_forward(self.setup.policy().wants_instance_hooks(), || {
            self.proofs
                .instance()
                .audit_step(&self.ebpf, self.proofs.image_coverage(), walk)
        })
    }

    /// Hook recursion-miss total and miss-caused fault raises (counts only).
    pub(crate) fn hook_miss_totals(&self) -> (u64, u64) {
        miss_totals_forward(|| self.proofs.instance().miss_totals())
    }

    pub(crate) fn query_images(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<ImageQueryBatch, ImageQueryRefusal> {
        one_shot_batch(self.query_images_raised(pins, window))
    }

    /// [`Self::query_images`], reporting whether the query's own
    /// internal pre/post audits raised the fault era: bracket callers
    /// must retry when it did, since reads outside the query predate
    /// the raise. One-shot callers without a bracket use
    /// [`Self::query_images`], which discards the flag.
    pub(crate) fn query_images_raised(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal> {
        if !self.setup.policy().wants_instance_hooks() {
            return Err(ImageQueryRefusal::Policy);
        }
        bracketed_query(
            &mut *self,
            |session| session.audit_image_continuity_raised(),
            |session| {
                session
                    .proofs
                    .image_query_mut()
                    .ok_or(ImageQueryRefusal::Coverage)?
                    .query(&mut session.ebpf, pins, window)
            },
            |_| check_deadline(window.deadline()),
        )
    }

    /// Acquire one watched file through retained proc custody and complete
    /// full-image/epoch/health brackets. `original_fence` is preserved exactly;
    /// the consumer must still compare it to its real current router fence.
    /// The callback lets that owner reject a change before this seal is issued.
    pub(crate) fn scan_image(
        &mut self,
        pin: &crate::process::PidPin,
        object: crate::discovery::identity::PinnedObjectId,
        window: ReadWindow,
        original_fence: u64,
        current_fence: impl Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        let (proc, watched, domain, file_slot) = live_scan_prepare(
            self.setup.policy().wants_instance_hooks(),
            || check_deadline(window.deadline()),
            || self.proofs.instance().watched(object).cloned(),
            || self.native_domain(),
            || pin.open_proc_dir(),
            |watched| watched.file_slot,
        )?;
        scan_image_seal(
            self,
            pin,
            proc,
            watched,
            window,
            current_fence,
            domain,
            file_slot,
            original_fence,
        )
    }

    /// Seal one provider-free interval for one watched file through
    /// retained proc custody and the same complete
    /// full-image/epoch/health brackets as [`Session::scan_image`],
    /// plus the live attach cell. `original_fence` is preserved
    /// exactly; the consumer must still compare it to its real
    /// current router fence. UNRUN: live acquisition stays out of
    /// tests; the birth tests seal through `acquire_test_absence`.
    #[allow(dead_code)] // No Session-loop wire until live activation.
    pub(crate) fn prove_image_absence(
        &mut self,
        pin: &crate::process::PidPin,
        object: crate::discovery::identity::PinnedObjectId,
        window: ReadWindow,
        original_fence: u64,
        current_fence: impl Fn() -> u64,
    ) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
        let (proc, watched, domain, file_slot) = live_scan_prepare(
            self.setup.policy().wants_instance_hooks(),
            || check_deadline(window.deadline()),
            || self.proofs.instance().watched(object).cloned(),
            || self.native_domain(),
            || pin.open_proc_dir(),
            |watched| watched.file_slot,
        )?;
        prove_image_absence_seal(
            self,
            pin,
            proc,
            watched,
            window,
            current_fence,
            domain,
            file_slot,
            original_fence,
        )
    }
}

/// A bracket query's internal audits bracket the native lookup: a
/// raise on either side invalidates reads outside the query.
pub(super) fn query_raised_union(pre: bool, post: bool) -> bool {
    pre || post
}

/// The bracket protocol behind [`Session::query_images_raised`],
/// over injectable steps so the wiring itself is unit-testable:
/// budget, audit, query, audit, budget — one audit step serves
/// both sides, so the post-audit cannot be dropped or replaced
/// independently of the pre-audit. A first-audit or budget
/// refusal runs nothing further; the second audit runs even when
/// the query refused (and its own refusal wins); the raised flag
/// is the union of both audits.
pub(super) fn bracketed_query<T, Batch>(
    session: &mut T,
    mut audit: impl FnMut(&mut T) -> Result<bool, ImageQueryRefusal>,
    run: impl FnOnce(&mut T) -> Result<Batch, ImageQueryRefusal>,
    budget: impl Fn(&mut T) -> Result<(), ImageQueryRefusal>,
) -> Result<(Batch, bool), ImageQueryRefusal> {
    budget(session)?;
    let pre_raised = audit(session)?;
    let result = run(session);
    let post_raised = audit(session)?;
    budget(session)?;
    let batch = result?;
    Ok((batch, query_raised_union(pre_raised, post_raised)))
}

/// The live scan source's query extraction: the batch must be the
/// session's own domain, its first image is the scanned pin's, and
/// the query's raised flag reaches the bracket unchanged.
pub(super) fn live_query_image(
    batch: ImageQueryBatch,
    raised: bool,
    domain: Option<NativeDomainId>,
) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
    if Some(batch.domain()) != domain {
        return Err(ImageQueryRefusal::Stream);
    }
    let image = batch
        .images
        .values()
        .next()
        .copied()
        .ok_or(ImageQueryRefusal::Unknown)?;
    Ok((image, raised))
}

/// The raised-aware query route the live scan draws on, behind a
/// seam a scripted source can serve in tests: the production
/// implementation is the session's own raised query.
pub(super) trait RaisedImageQuery {
    fn raised_query(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal>;
    fn query_domain(&self) -> Option<NativeDomainId>;
}

impl RaisedImageQuery for super::super::Session {
    fn raised_query(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal> {
        self.query_images_raised(pins, window)
    }
    fn query_domain(&self) -> Option<NativeDomainId> {
        self.native_domain()
    }
}

/// The live scan source's audit step: budget, custody check, the
/// session audit, budget — the audit's raised flag reaches the
/// scan bracket unchanged.
pub(super) fn live_scan_audit(
    mut budget: impl FnMut() -> Result<(), ImageQueryRefusal>,
    unchanged: impl Fn() -> Result<bool, ImageQueryRefusal>,
    raised: impl FnOnce() -> Result<bool, ImageQueryRefusal>,
) -> Result<bool, ImageQueryRefusal> {
    budget()?;
    if !unchanged()? {
        return Err(ImageQueryRefusal::Custody);
    }
    let raised = raised()?;
    budget()?;
    Ok(raised)
}

/// The live scan's one query, for any [`RaisedImageQuery`]: the
/// raised flag from that query reaches the scan bracket
/// unchanged (never the flag-discarding one-shot route).
pub(super) fn live_scan_query<S: RaisedImageQuery>(
    source: &mut S,
    pin: &crate::process::PidPin,
    window: ReadWindow,
) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
    let (batch, raised) = source.raised_query(&[pin], window)?;
    live_query_image(batch, raised, source.query_domain())
}

pub(super) struct LiveImageScan<'a, F> {
    pub(super) session: &'a mut super::super::Session,
    pub(super) pin: &'a crate::process::PidPin,
    pub(super) proc: crate::process::ProcPin<'a>,
    pub(super) watched: super::super::WatchedFile,
    pub(super) window: ReadWindow,
    pub(super) current_fence: F,
}

impl<F: Fn() -> u64> ScanSource for LiveImageScan<'_, F> {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        check_deadline(self.window.deadline())
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        let window = self.window;
        let watched = &self.watched;
        let session = &mut self.session;
        live_scan_audit(
            || check_deadline(window.deadline()),
            || {
                watched
                    .check_unchanged()
                    .map_err(|_| ImageQueryRefusal::Custody)
            },
            || session.audit_image_continuity_raised(),
        )
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        live_scan_query(self.session, self.pin, self.window)
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        self.budget()?;
        let maps = self.session.instance_maps();
        let record = maps
            .record(self.pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?)
            .map_err(|_| ImageQueryRefusal::Coverage)?;
        let (local, record_flags) = record.map_or((0, 0), |record| {
            (
                record
                    .slot_plus1
                    .iter()
                    .position(|slot| *slot == u64::from(self.watched.file_slot) + 1)
                    .map_or(0, |index| record.epoch[index]),
                record.flags,
            )
        });
        let reading = CompleteEpochs {
            local,
            record_flags,
            global: maps
                .global(self.watched.file_slot)
                .map_err(|_| ImageQueryRefusal::Coverage)?,
            fault: maps.fault().map_err(|_| ImageQueryRefusal::Coverage)?,
            sticky: maps.sticky().map_err(|_| ImageQueryRefusal::Coverage)?,
        };
        self.budget()?;
        Ok(reading)
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        read_confirmed_ranges_with(
            &self.proc,
            &self.watched.all_maps_keys(),
            &self.watched.mapped_as(false),
            self.window.deadline(),
            8 * 1024 * 1024,
            || {},
        )
    }
    fn program(&mut self) -> Option<crate::discovery::caller_registry::ExeIdentity> {
        crate::discovery::caller_registry::read_exe_image(self.pin.pid())
    }

    fn fence(&self, original: u64) -> bool {
        (self.current_fence)() == original
    }
}

impl<F: Fn() -> u64> AbsenceScanSource for LiveImageScan<'_, F> {
    fn watched_keys(&self) -> Vec<scopekit_procfs::maps::ObjectKey> {
        self.watched.all_maps_keys()
    }
    fn watched_identities(&self) -> Vec<crate::discovery::instances::MappedFileIdentity> {
        // One that may be the file counts as the file: nothing is called absent.
        self.watched.mapped_as(true)
    }
    fn entries(&mut self) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal> {
        let maps = read_settled_maps(|| {
            let bytes = self
                .proc
                .read_maps(self.window.deadline(), ABSENCE_MAPS_BYTES)
                .map_err(|_| ImageQueryRefusal::Custody)?;
            parse_absence_maps(&bytes, self.window.max_rows().min(ABSENCE_MAPS_ROWS))
        })?;
        settled_or_refused(maps).map_err(|_| ImageQueryRefusal::Stream)
    }
    fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal> {
        self.budget()?;
        self.session
            .instance_maps()
            .attach_cell()
            .map_err(|_| ImageQueryRefusal::Coverage)
    }
    fn confirm(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal> {
        // The positive path's exact confirmation: the VMA's own file
        // through its map_files link.
        self.proc
            .mapped_file_identity(start, end, self.window.deadline())
            .map(Into::into)
            .map_err(|_| ImageQueryRefusal::Custody)
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs

use super::*;

/// One backlog object's shared pin plus its mapper estimate, cloned from
/// the host when the backlog forms (after passes), so collection ticks can
/// extend host-free.
pub(super) struct CachedTickTarget {
    pub(super) target: RetainedInventoryTarget,
    pub(super) mappers: MapperEstimate,
}

/// The collection ticks' host-free [`CaptureTargets`]: shared pins cloned
/// at the last pass, never a host borrow while the catalog is collected.
pub(super) struct TickTargets<'a> {
    pub(super) cached: &'a BTreeMap<AttachObjectId, CachedTickTarget>,
}

impl CaptureTargets for TickTargets<'_> {
    fn target(&self, object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        self.cached.get(&object).map(|cached| &cached.target)
    }

    fn mappers(&self, object: AttachObjectId) -> MapperEstimate {
        self.cached
            .get(&object)
            .map(|cached| cached.mappers)
            .unwrap_or(MapperEstimate::Unknown)
    }
}

/// Merges one tick extend's receipt into the pass-to-pass buffer: endpoint
/// rows accumulate in tick order, counts saturate-add, the wall-time max
/// folds, the first refusal wins and the last custody wins. The tick's
/// deferred re-queues into `backlog` (ahead of the untouched suffix past
/// `take`, as before); the buffer never holds deferred, so the pass
/// receipt reports it if still deferred. The destructure is exhaustive on
/// purpose — no `..` rest — so a new receipt or delta field fails to
/// compile here until it chooses its merge.
pub(super) fn merge_tick_receipt(
    buffer: &mut ExtendReceipt,
    tick: ExtendReceipt,
    backlog: &mut TargetDelta,
    take: usize,
) {
    let ExtendReceipt {
        activated_roots,
        exec_coverage,
        attached,
        failed,
        known,
        deferred,
        fd_exhausted,
        info_return_deferred,
        info_return_refused_hazard,
        info_revoked,
        info_revoke_failed,
        info_lane_unavailable,
        info_lane_reason,
        halt_closed_links,
        refused,
        custody,
        attach_ns_total,
        attach_ns_max,
        groups,
    } = tick;
    buffer.activated_roots |= activated_roots;
    if buffer.exec_coverage.is_none() {
        buffer.exec_coverage = exec_coverage;
    }
    buffer.attached.extend(attached);
    buffer.failed.extend(failed);
    buffer.known.extend(known);
    let TargetDelta {
        endpoints: deferred_endpoints,
        objects: _deferred_objects,
        info_revoked: deferred_revocations,
    } = deferred;
    // Ticks only shrink the endpoint list, so the old objects stay a
    // valid superset: no per-tick rebuild over the whole backlog
    // (extends look up only their delta; the next pass receipt makes
    // the objects exact again). The tick's `_deferred_objects` drop
    // here, by name.
    let mut rest = backlog.endpoints.split_off(take);
    let mut endpoints = deferred_endpoints;
    endpoints.append(&mut rest);
    backlog.endpoints = endpoints;
    backlog.info_revoked.extend(deferred_revocations);
    buffer.fd_exhausted |= fd_exhausted;
    buffer.info_return_deferred = buffer
        .info_return_deferred
        .saturating_add(info_return_deferred);
    buffer.info_return_refused_hazard = buffer
        .info_return_refused_hazard
        .saturating_add(info_return_refused_hazard);
    buffer.info_revoked = buffer.info_revoked.saturating_add(info_revoked);
    buffer.info_revoke_failed = buffer.info_revoke_failed.saturating_add(info_revoke_failed);
    buffer.info_lane_unavailable = buffer
        .info_lane_unavailable
        .saturating_add(info_lane_unavailable);
    if buffer.info_lane_reason.is_none() {
        buffer.info_lane_reason = info_lane_reason;
    }
    buffer.halt_closed_links = buffer.halt_closed_links.saturating_add(halt_closed_links);
    if buffer.refused.is_none() {
        buffer.refused = refused;
    }
    if custody.is_some() {
        buffer.custody = custody;
    }
    buffer.attach_ns_total = buffer.attach_ns_total.saturating_add(attach_ns_total);
    buffer.attach_ns_max = buffer.attach_ns_max.max(attach_ns_max);
    buffer.groups.extend(groups);
}

/// Whether a merged tick buffer forwards as its own receipt: endpoint
/// progress, a refusal, coverage, or any INFO count does; custody,
/// descriptor exhaustion and attach-cost diagnostics alone do not (the
/// pass receipt carries custody anyway, and exhaustion re-probes on the
/// next pass). The destructure is exhaustive on purpose — no `..` rest —
/// so a new receipt field fails to compile here until it chooses a side.
/// The `deferred.*` arms below are safe-direction placeholders: the
/// merge never buffers deferred, so they cannot fire today, but a
/// receipt that ever carried deferred must forward rather than drop it.
pub(super) fn tick_receipt_forwards(receipt: &ExtendReceipt) -> bool {
    let ExtendReceipt {
        activated_roots,
        exec_coverage,
        attached,
        failed,
        known,
        deferred,
        fd_exhausted: _fd_exhausted,
        info_return_deferred,
        info_return_refused_hazard,
        info_revoked,
        info_revoke_failed,
        info_lane_unavailable,
        info_lane_reason,
        halt_closed_links: _halt_closed_links,
        refused,
        custody: _custody,
        attach_ns_total: _attach_ns_total,
        attach_ns_max: _attach_ns_max,
        groups: _groups,
    } = receipt;
    !attached.is_empty()
        || !failed.is_empty()
        || !known.is_empty()
        || refused.is_some()
        || *info_return_deferred > 0
        || *info_return_refused_hazard > 0
        || *info_revoked > 0
        || *info_revoke_failed > 0
        || *info_lane_unavailable > 0
        || info_lane_reason.is_some()
        || *activated_roots
        || exec_coverage.is_some()
        || !deferred.endpoints.is_empty()
        || !deferred.objects.is_empty()
        || !deferred.info_revoked.is_empty()
}

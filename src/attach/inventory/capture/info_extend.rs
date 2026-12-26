//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture.rs

use super::*;
use std::collections::BTreeMap;

/// The incremental entry transaction over any link IO (the fake one in
/// unit tests), under the book's backend. `custody` is the PID-scope
/// check; `now` stamps attaches.
/// Keymeta Task 7 (spec §17.4, INV-2): pending-return visits per
/// extend for the INFO revocation filter. Each visited Single and
/// each visited Multi site spends one credit; the unvisited suffix
/// requeues for later extends instead of consuming the whole
/// service window ahead of every attach.
pub(super) const INFO_RETURN_RETRY_PER_EXTEND: usize = scopekit_credit::STRIDE as usize;

/// Keymeta Task 7 (spec §17.4, INV-2): the one bounded-work owner
/// for info-return retries. Every visit — a Singles retry, a Multi
/// site filter step (excluded indexes included) — passes through
/// this owner: `poll` gates the queue head, `charge` spends one
/// post-gate unit, `visit` gates and spends one filter step
/// atomically, and `window_open` rechecks the window where no
/// visit is spent. Nothing is visited at or past the extend
/// deadline or past the visit allowance. The two gate orders are
/// deliberate and table-pinned: the queue gate always samples the
/// clock, while a filter step skips sampling once spent.
pub(super) struct InfoRetryBudget<'a> {
    pub(super) remaining: usize,
    pub(super) deadline: Instant,
    pub(super) now: &'a mut dyn FnMut() -> Instant,
}

impl<'a> InfoRetryBudget<'a> {
    pub(super) fn new(deadline: Instant, now: &'a mut dyn FnMut() -> Instant) -> Self {
        Self {
            remaining: INFO_RETURN_RETRY_PER_EXTEND,
            deadline,
            now,
        }
    }

    /// Whether a visit may start: inside the window with allowance
    /// left. Always samples the clock, like the queue gate it owns.
    pub(super) fn poll(&mut self) -> bool {
        (self.now)() < self.deadline && self.remaining > 0
    }

    /// Spend one visit unit after a successful `poll`. The Singles
    /// retry charges here; the Multi filter charges through `visit`.
    pub(super) fn charge(&mut self) {
        self.remaining -= 1;
    }

    /// Gate and spend one filter step atomically. Skips sampling
    /// once spent, like the site gates it owns.
    pub(super) fn visit(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        if (self.now)() >= self.deadline {
            return false;
        }
        self.remaining -= 1;
        true
    }

    /// Whether native work may start: inside the window. Allowance
    /// is for visits, so the pre-work check and a completed
    /// filter's single attach consult the window only.
    pub(super) fn window_open(&mut self) -> bool {
        (self.now)() < self.deadline
    }

    /// Visits spent so far this call, for the bound table.
    pub(super) fn spent(&self) -> usize {
        INFO_RETURN_RETRY_PER_EXTEND - self.remaining
    }
}

#[allow(clippy::too_many_arguments)]
/// Keymeta Task 7 (spec §17.4, N4): retry the private info-return
/// pending list first on every extend, within the same window and
/// visit allowance. An attached endpoint stays `known`; the retry
/// links its return and publishes `INFO_KIND` once. EMFILE re-parks
/// the rest with the named counted gap and stops (descriptors are
/// still exhausted); deterministic refusals fail disclosed with
/// links retained. Returns the visits spent, for the bound table.
pub(super) fn retry_info_returns<I: InventoryLinkIo>(
    io: &mut I,
    targets: &InventoryTargets,
    links: &mut Vec<InventoryLinked<I::Link>>,
    book: &mut CaptureBook,
    receipt: &mut ExtendReceipt,
    deadline: Instant,
    now: &mut dyn FnMut() -> Instant,
) -> usize {
    // In-place queue: the deque moves out once and moves back once,
    // and every yield pushes the front item back into the SAME deque
    // before moving it back — never `append` across deques, which
    // copies both backing slices scaled to the whole queue. An
    // expired call before any work touches nothing at all.
    if book.info_return_pending.is_empty() {
        return 0;
    }
    // The one bounded-work owner for this call: every gate and
    // charge below consults it, so the bound has one wording.
    let mut budget = InfoRetryBudget::new(deadline, now);
    if !budget.window_open() {
        return budget.spent();
    }
    // Keymeta Task 7 (spec §17.4): the hazard gate refuses once for
    // the capture — a parked return (or group) drops here counted,
    // per endpoint (a Multi group counts its sites), instead of
    // linking. The refusal sticks in `info_return_refused`, so no
    // later extend re-probes or re-parks.
    if !book.info_returns_admitted() {
        let queue: VecDeque<InfoReturnPending> = std::mem::take(&mut book.info_return_pending);
        for next in queue {
            match next {
                InfoReturnPending::Singles(_) => {
                    receipt.info_return_refused_hazard += 1;
                }
                InfoReturnPending::Multi { sites, .. } => {
                    receipt.info_return_refused_hazard += sites.len() as u64;
                }
            }
        }
        return budget.spent();
    }
    let mut queue: VecDeque<InfoReturnPending> = std::mem::take(&mut book.info_return_pending);
    while !queue.is_empty() {
        // The window and allowance gate every visit before popping:
        // nothing — not even a revoked Single's drop — is visited
        // at or past the deadline or past the visit allowance, and
        // an expired or spent extend moves no queue storage.
        if !budget.poll() {
            book.info_return_pending = queue;
            return budget.spent();
        }
        let Some(next) = queue.pop_front() else {
            break;
        };
        match next {
            InfoReturnPending::Singles(endpoint) => {
                budget.charge();
                // Revoked endpoints (spec §17.4) drop here, at
                // their retry: the staging extend already recorded
                // the revocation, so no return link is ever
                // attempted for them again.
                if book.info_revoked.contains(&endpoint.id.0) {
                    continue;
                }
                let Some(kind) = endpoint.info_kind else {
                    continue;
                };
                let entry = InventoryEndpoint {
                    id: endpoint.id.0,
                    object: PinnedObjectId(endpoint.object.index()),
                    file_offset: endpoint.file_offset,
                    abi: endpoint.abi,
                    info_kind: Some(kind),
                };
                let before = links.len();
                let attached = attach_published_return_with(io, targets, &entry, links);
                let retained = links.len() > before;
                match attached {
                    Err(error) if !retained && crate::attach::is_fd_exhaustion(&error) => {
                        receipt.info_return_deferred += 1;
                        queue.push_front(InfoReturnPending::Singles(endpoint));
                        book.info_return_pending = queue;
                        return budget.spent();
                    }
                    Err(error) => {
                        book.fail(receipt, &endpoint, format!("{error:#}"), retained);
                    }
                    Ok(()) => {
                        if let Err(error) =
                            io.publish_info_kind(entry.id, kind).with_context(|| {
                                format!("publishing info kind for endpoint {}", entry.id)
                            })
                        {
                            book.fail(receipt, &endpoint, format!("{error:#}"), true);
                        }
                    }
                }
            }
            InfoReturnPending::Multi {
                object,
                sites,
                entry_serial,
                mut validated,
                mut validated_epoch,
                mut excluded,
                mut staged,
                mut staged_points,
            } => {
                let epoch = book.info_revoked_epoch;
                validated = validated.min(sites.len());
                // A newer revocation epoch revalidates from the first
                // site under the same visit allowance: survivors the
                // filter kept under an older set drop here when the
                // set has since revoked them, before any publication.
                // Excluded bits stay (revocation is irreversible), so
                // a resumed filter never rechecks them; the staged
                // survivors clear and rebuild under the allowance.
                if validated_epoch != epoch {
                    validated = 0;
                    validated_epoch = epoch;
                    staged.clear();
                    staged_points.clear();
                }
                // In-place cursor: the storage stays across yields and
                // only the cursor, the exclusion mask and the staged
                // survivors advance — no `to_vec` of the visited
                // prefix and no `extend_from_slice` of the unvisited
                // suffix. Each visited site spends one visit credit,
                // excluded indexes included (site-index work under
                // INV-2); each surviving visit pushes its site and
                // its attach point, already charged, so completion
                // needs no post-filter scan or copy.
                let mut yielded = false;
                while validated < sites.len() {
                    if multi_site_excluded(&excluded, validated) {
                        if !budget.visit() {
                            yielded = true;
                            break;
                        }
                        validated += 1;
                        continue;
                    }
                    if !budget.visit() {
                        yielded = true;
                        break;
                    }
                    let site = sites[validated];
                    if book.info_revoked.contains(&site.endpoint) {
                        multi_site_exclude(&mut excluded, validated);
                    } else {
                        staged.push(site);
                        staged_points.push((site.file_offset, site.cookie));
                    }
                    validated += 1;
                }
                if yielded {
                    queue.push_front(InfoReturnPending::Multi {
                        object,
                        sites,
                        entry_serial,
                        validated,
                        validated_epoch,
                        excluded,
                        staged,
                        staged_points,
                    });
                    book.info_return_pending = queue;
                    return budget.spent();
                }
                // Filter complete: the staged survivors were built
                // during credited visits, so no scan or copy runs
                // here. An empty stage drops the fully revoked group.
                if staged.is_empty() {
                    continue;
                }
                // The filter spent time: recheck the window before
                // native work. The original vector, cursor, mask and
                // staged survivors requeue unchanged — never a
                // rebuilt survivors-only copy.
                if !budget.window_open() {
                    queue.push_front(InfoReturnPending::Multi {
                        object,
                        sites,
                        entry_serial,
                        validated,
                        validated_epoch,
                        excluded,
                        staged,
                        staged_points,
                    });
                    book.info_return_pending = queue;
                    return budget.spent();
                }
                let local = PinnedObjectId(object.index());
                let retry = |book: &mut CaptureBook,
                             receipt: &mut ExtendReceipt,
                             sites: &[PendingReturnSite],
                             reason: String| {
                    for site in sites {
                        book.failed.insert(site.endpoint, reason.clone());
                        receipt.failed.push(EndpointFailure {
                            id: EndpointId(site.endpoint),
                            object,
                            reason: reason.clone(),
                            link_retained: true,
                        });
                    }
                };
                if let Err(error) = targets.check_object(local) {
                    retry(book, receipt, &staged, format!("{error:#}"));
                    continue;
                }
                let Some(hook) = targets.hook_file(local) else {
                    retry(
                        book,
                        receipt,
                        &staged,
                        "missing Inventory target pin".into(),
                    );
                    continue;
                };
                let attached = io.attach_return_group(InventoryGroupRequest {
                    program: "p11_info_return",
                    path: &hook.path(),
                    sites: &staged_points,
                });
                let attached = attached
                    .map(|attached| attached.unless_changed(io, &hook, staged_points.len()));
                match attached {
                    Err(scopekit_uprobe_multi::BisectHalt {
                        halt: scopekit_uprobe_multi::GroupHalt::Exhausted(_),
                        closed_leaves,
                    }) => {
                        receipt.halt_closed_links += closed_leaves;
                        receipt.info_return_deferred += 1;
                        queue.push_front(InfoReturnPending::Multi {
                            object,
                            sites,
                            entry_serial,
                            validated,
                            validated_epoch,
                            excluded,
                            staged,
                            staged_points,
                        });
                        book.info_return_pending = queue;
                        return budget.spent();
                    }
                    Err(scopekit_uprobe_multi::BisectHalt {
                        halt: scopekit_uprobe_multi::GroupHalt::Unsupported(error),
                        closed_leaves,
                    }) => {
                        receipt.halt_closed_links += closed_leaves;
                        retry(
                            book,
                            receipt,
                            &staged,
                            format!("uretprobe-multi refused by the running kernel: {error}"),
                        );
                        continue;
                    }
                    Ok(attach) => {
                        // The return group carries its entry group's
                        // serial (the `ReturnGroup` variant
                        // distinguishes custody): entry serials are
                        // unique, so retried groups never share one.
                        let serial = entry_serial;
                        for handle in attach.links {
                            links.push(InventoryLinked {
                                target: InventoryLinkIdentity::ReturnGroup(serial),
                                handle,
                            });
                        }
                        let refused: BTreeMap<usize, std::io::Error> =
                            attach.refused.into_iter().collect();
                        let mut survivors = Vec::with_capacity(staged.len());
                        for (index, site) in staged.iter().enumerate() {
                            if let Some(error) = refused.get(&index) {
                                book.failed.insert(site.endpoint, format!("{error}"));
                                receipt.failed.push(EndpointFailure {
                                    id: EndpointId(site.endpoint),
                                    object,
                                    reason: format!(
                                        "attaching Inventory return {} in group {serial}: {error}",
                                        site.endpoint
                                    ),
                                    link_retained: true,
                                });
                                continue;
                            }
                            if let Err(error) = io
                                .publish_info_kind(site.endpoint, site.kind)
                                .with_context(|| {
                                    format!("publishing info kind for endpoint {}", site.endpoint)
                                })
                            {
                                book.failed.insert(site.endpoint, format!("{error:#}"));
                                receipt.failed.push(EndpointFailure {
                                    id: EndpointId(site.endpoint),
                                    object,
                                    reason: format!("{error:#}"),
                                    link_retained: true,
                                });
                                continue;
                            }
                            survivors.push(site.endpoint);
                        }
                        if return_group_links(links, serial) > 0 {
                            receipt.groups.push(AttachGroup {
                                serial,
                                object,
                                program: "p11_info_return",
                                members: survivors
                                    .iter()
                                    .map(|endpoint| EndpointId(*endpoint))
                                    .collect(),
                                links: return_group_links(links, serial),
                            });
                        }
                    }
                }
            }
        }
    }
    budget.spent()
}

/// Keymeta Task 7 (spec §17.4, INV-2): cell writes per extend for
/// INFO revocations. Revocation authority (fresh downgrade, pending
/// purge, row rejection) applies to every staged endpoint at once;
/// only the map writes pace out — at most this many per extend and
/// none at or past the extend deadline, the rest requeuing.
pub(super) const INFO_REVOKE_PER_EXTEND: usize = 64;

/// Keymeta Task 7 (spec §17.4): apply this extend's INFO
/// revocations before any attach or pending retry. Fresh endpoints
/// whose ids revoked downgrade to usage-only (never publish new
/// info state for them); pending info returns for revoked ids are
/// purged; each revoked INFO_KIND cell writes back to zero (FULL
/// only — P0 carries no map). Failed writes requeue for the next
/// extend and count; successes count. Usage attaches proceed
/// regardless.
pub(super) fn revoke_info_kinds<I: InventoryLinkIo>(
    io: &mut I,
    book: &mut CaptureBook,
    delta: &mut TargetDelta,
    receipt: &mut ExtendReceipt,
    deadline: Instant,
) {
    let fresh = std::mem::take(&mut delta.info_revoked);
    if fresh.is_empty() && book.pending_info_revoke.is_empty() {
        return;
    }
    // P0 counts staged revocations without attempting any write, so
    // it keeps the carried-plus-fresh total even for duplicates.
    let carried = book.pending_info_revoke.len();
    // Revocation authority applies to every staged endpoint at once
    // (spec §17.4): fresh copies downgrade, pending info returns
    // drop at their retry, and the coordinator already rejects their
    // rows — before any map write, paced or not. Staging touches
    // only the fresh delta plus indexed queue membership, never a
    // scan over the whole write backlog.
    let mut revoked_grew = false;
    for id in &fresh {
        revoked_grew |= book.info_revoked.insert(id.0);
        if !book.pending_info_revoke_step.contains_key(id) {
            book.pending_info_revoke.push_back(*id);
            book.pending_info_revoke_step
                .insert(*id, super::super::RevokeSubstep::ReadInitial);
        }
    }
    if revoked_grew {
        book.info_revoked_epoch = book.info_revoked_epoch.saturating_add(1);
    }
    for endpoint in &mut delta.endpoints {
        if book.info_revoked.contains(&endpoint.id.0) {
            endpoint.info_kind = None;
        }
    }
    // Only the cell writes pace out: at most one extend's allowance,
    // oldest cells first, and none at or past the extend deadline.
    // Paced-out endpoints keep their queue place silently (pacing is
    // not failure); failed writes cycle to the back counted, so
    // unattempted cells always get a turn. Each queued cell attempts
    // at most once per extend, and each attempt spends one credit of
    // the extend's allowance. P0 carries no map, so its revokes cost
    // no native work and pace nothing.
    if cfg!(feature = "stub-object-attributes") {
        let staged = carried.saturating_add(fresh.len()) as u64;
        receipt.info_revoked = receipt.info_revoked.saturating_add(staged);
        book.pending_info_revoke.clear();
        book.pending_info_revoke_step.clear();
        return;
    }
    let mut remaining = book.pending_info_revoke.len().min(INFO_REVOKE_PER_EXTEND);
    while remaining > 0 {
        if crate::clock::now() >= deadline {
            break;
        }
        let Some(id) = book.pending_info_revoke.pop_front() else {
            break;
        };
        let resume = book
            .pending_info_revoke_step
            .get(&id)
            .copied()
            .unwrap_or(super::super::RevokeSubstep::ReadInitial);
        remaining -= 1;
        match io.revoke_info_kind(id.0, resume, deadline, &mut crate::clock::now) {
            Ok(super::super::RevokeStepOutcome::Done) => {
                book.pending_info_revoke_step.remove(&id);
                receipt.info_revoked = receipt.info_revoked.saturating_add(1);
            }
            Ok(super::super::RevokeStepOutcome::Yielded { next }) => {
                book.pending_info_revoke_step.insert(id, next);
                book.pending_info_revoke.push_back(id);
            }
            Err(_) => {
                receipt.info_revoke_failed = receipt.info_revoke_failed.saturating_add(1);
                book.pending_info_revoke_step
                    .insert(id, super::super::RevokeSubstep::ReadInitial);
                book.pending_info_revoke.push_back(id);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extend_entries_with<I: InventoryLinkIo>(
    io: &mut I,
    targets: &mut InventoryTargets,
    links: &mut Vec<InventoryLinked<I::Link>>,
    book: &mut CaptureBook,
    mut delta: TargetDelta,
    source: &dyn CaptureTargets,
    window: ExtendWindow,
    custody: &mut dyn FnMut() -> std::result::Result<(), String>,
    now: &mut dyn FnMut() -> u64,
    receipt: &mut ExtendReceipt,
) {
    let mut places = BTreeMap::new();
    for (place, endpoint) in delta.endpoints.iter().enumerate() {
        places.entry(endpoint.id).or_insert(place);
    }
    // A file that is being read again gets its hooks once it is proven. All
    // these files share one wait, and it leaves time for the other hooks.
    let began = crate::clock::now();
    let left = window.deadline.saturating_duration_since(began);
    let objects: BTreeSet<_> = delta.endpoints.iter().map(|one| one.object).collect();
    let targets_of = objects
        .into_iter()
        .filter(|one| source.target(*one).is_some());
    let answers = answers_by(targets_of, began + SOON.min(left / 2), |object, time| {
        let target = source.target(object).ok_or("no target")?;
        target.file_answer_for(time)
    });
    let (waiting, ready) = delta
        .endpoints
        .into_iter()
        .partition::<Vec<_>, _>(|endpoint| {
            answers.get(&endpoint.object) == Some(&Ok(FileAnswer::Reading))
        });
    delta.endpoints = ready;
    defer_unknown(book, receipt, &waiting);
    // Keymeta Task 7 (spec §17.4): revocations first — a revoked
    // endpoint must not attach info state or retry a pending info
    // return in this same extend.
    revoke_info_kinds(io, book, &mut delta, receipt, window.deadline);
    // A degraded INFO lane (requested, but its programs refused
    // to load or its ring refused to open) downgrades every fresh
    // info endpoint to usage-only before any hazard consult: the
    // entries link and record, each downgrade counts, and the
    // named cause rides the first receipt that can carry it. The
    // stripped kind rides into the deferred backlog too, so a
    // resubmitted endpoint is not counted twice.
    if book.info_lane_gap.is_some() {
        if !book.info_lane_gap_reported {
            receipt.info_lane_reason.clone_from(&book.info_lane_gap);
            book.info_lane_gap_reported = true;
        }
        for endpoint in &mut delta.endpoints {
            if endpoint.info_kind.take().is_some() {
                receipt.info_lane_unavailable = receipt.info_lane_unavailable.saturating_add(1);
            }
        }
    }
    // Keymeta Task 7 (spec §17.4): the uretprobe-vs-seccomp admission
    // every other return-probe path takes, once per capture through
    // the retained approval. On refusal the fresh info endpoints
    // downgrade here — `info_kind` unset, so the entries link
    // usage-only with no return link and no `INFO_KIND` publish —
    // and count the named gap per endpoint. The stripped kind rides
    // into the deferred backlog too, so a resubmitted endpoint is
    // not counted twice. P0 carries no info programs, so it neither
    // probes nor downgrades. The consult is lazy: an extend with no
    // info endpoints and no pendings reports the cached verdict
    // without probing, so info-free captures never self-probe.
    let info_may_attach = !book.info_return_pending.is_empty()
        || delta
            .endpoints
            .iter()
            .any(|endpoint| endpoint.info_kind.is_some());
    let info_admitted = if cfg!(feature = "stub-object-attributes") || !info_may_attach {
        !book.info_return_refused
    } else {
        book.info_returns_admitted()
    };
    if !info_admitted {
        for endpoint in &mut delta.endpoints {
            if endpoint.info_kind.take().is_some() {
                receipt.info_return_refused_hazard += 1;
            }
        }
    }
    // Keymeta Task 7 (spec §17.4, N4): every extend retries the
    // private info-return pending list first, within the same
    // window; the endpoints stay `known`.
    retry_info_returns(
        io,
        targets,
        links,
        book,
        receipt,
        window.deadline,
        &mut crate::clock::now,
    );
    match book.backend {
        AttachBackend::Singles => extend_singles_with(
            io, targets, links, book, delta, source, window, custody, now, receipt,
        ),
        AttachBackend::Multi => extend_groups_with(
            io, targets, links, book, delta, source, window, custody, now, receipt,
        ),
    }
    // What is left waits in the order in which it was given.
    let left = &mut receipt.deferred.endpoints;
    left.sort_by_key(|endpoint| places.get(&endpoint.id).copied());
}

/// The endpoints of `delta[from..]` this capture has not handled, deferred.
pub(super) fn defer_unknown(
    book: &CaptureBook,
    receipt: &mut ExtendReceipt,
    rest: &[AttachEndpoint],
) {
    let rest: Vec<AttachEndpoint> = rest
        .iter()
        .filter(|endpoint| !book.knows(endpoint.id.0))
        .copied()
        .collect();
    defer(receipt, &rest);
}

/// One endpoint's pre-attach transaction, shared by both backends: the
/// object's retained pin (a shared clone of the attach set's), the entry
/// record and its validation, and the ENDPOINT_OBJECT binding published
/// (or, for a published-but-unattached entry, the standing binding
/// checked). `None`: the endpoint failed and is recorded as failed.
pub(super) fn admit_entry<I: InventoryLinkIo>(
    io: &mut I,
    targets: &mut InventoryTargets,
    book: &mut CaptureBook,
    endpoint: &AttachEndpoint,
    source: &dyn CaptureTargets,
    receipt: &mut ExtendReceipt,
) -> Option<InventoryEndpoint> {
    let local = PinnedObjectId(endpoint.object.index());
    let entry = InventoryEndpoint {
        id: endpoint.id.0,
        object: local,
        file_offset: endpoint.file_offset,
        abi: endpoint.abi,
        // Keymeta Task 7 (spec §17.4): the attach set's kind rides
        // into the entry; P0 forces usage-only (the P0 object
        // carries no info programs).
        info_kind: if cfg!(feature = "stub-object-attributes") {
            None
        } else {
            endpoint.info_kind
        },
    };
    // Published but unattached (an earlier attach hit EMFILE): the
    // binding and the entry record stand; only the attach is retried.
    let republish = !book.published.contains_key(&entry.id);
    if republish && !targets.holds_object(local) {
        match source.target(endpoint.object) {
            Some(target) => targets.retain_object(local, target.share()),
            None => {
                book.fail(
                    receipt,
                    endpoint,
                    format!(
                        "the attach set holds no retained target for object {}",
                        endpoint.object.index()
                    ),
                    false,
                );
                return None;
            }
        }
    }
    if republish {
        let checked = targets
            .record_entry(entry)
            .and_then(|()| validate_entry(targets, &entry))
            .and_then(|()| {
                targets
                    .check_object(local)
                    .with_context(|| format!("before publishing Inventory endpoint {}", entry.id))
            });
        if let Err(error) = checked {
            book.fail(receipt, endpoint, format!("{error:#}"), false);
            return None;
        }
        if let Err(error) = io
            .publish_endpoint(entry.id, entry.object)
            .with_context(|| format!("publishing Inventory endpoint {}", entry.id))
        {
            // The cell's content is unknown: no binding is recorded, so
            // a row naming this endpoint is integrity evidence.
            book.fail(receipt, endpoint, format!("{error:#}"), false);
            return None;
        }
        book.published.insert(entry.id, endpoint.object);
    } else if book.published.get(&entry.id) != Some(&endpoint.object) {
        book.fail(
            receipt,
            endpoint,
            format!(
                "Inventory endpoint {} was published for another object",
                entry.id
            ),
            false,
        );
        return None;
    }
    Some(entry)
}

/// Keymeta Task 7 Singles info return (spec §17.4, N4): attach the
/// return after its entry linked, then publish `INFO_KIND` once.
/// EMFILE (or an expired window) parks the endpoint on the private
/// pending list — counted only on EMFILE — and reports
/// attached-anyway (`None`); a deterministic refusal or a
/// publication failure reports its reason for a disclosed fail with
/// links retained.
#[allow(clippy::too_many_arguments)]
pub(super) fn attempt_info_return_singles<I: InventoryLinkIo>(
    io: &mut I,
    targets: &InventoryTargets,
    links: &mut Vec<InventoryLinked<I::Link>>,
    book: &mut CaptureBook,
    endpoint: &AttachEndpoint,
    entry: &InventoryEndpoint,
    kind: u8,
    receipt: &mut ExtendReceipt,
    deadline: Instant,
) -> Option<String> {
    if crate::clock::now() >= deadline {
        book.info_return_pending
            .push_back(InfoReturnPending::Singles(*endpoint));
        return None;
    }
    let before = links.len();
    let attached = attach_published_return_with(io, targets, entry, links);
    let retained = links.len() > before;
    match attached {
        Err(error) if !retained && crate::attach::is_fd_exhaustion(&error) => {
            // Descriptors ran out: nothing about this endpoint is
            // wrong. It stays attached (its usage entry still
            // records); the return retries from the pending list.
            receipt.info_return_deferred += 1;
            book.info_return_pending
                .push_back(InfoReturnPending::Singles(*endpoint));
            None
        }
        Err(error) => Some(format!("{error:#}")),
        Ok(()) => {
            if let Err(error) = io
                .publish_info_kind(entry.id, kind)
                .with_context(|| format!("publishing info kind for endpoint {}", entry.id))
            {
                return Some(format!("{error:#}"));
            }
            None
        }
    }
}

/// Singles: one perf link per entry, each published, attached and checked
/// before the next.
#[allow(clippy::too_many_arguments)]
pub(super) fn extend_singles_with<I: InventoryLinkIo>(
    io: &mut I,
    targets: &mut InventoryTargets,
    links: &mut Vec<InventoryLinked<I::Link>>,
    book: &mut CaptureBook,
    delta: TargetDelta,
    source: &dyn CaptureTargets,
    window: ExtendWindow,
    custody: &mut dyn FnMut() -> std::result::Result<(), String>,
    now: &mut dyn FnMut() -> u64,
    receipt: &mut ExtendReceipt,
) {
    let mut attempted = 0usize;
    for (index, endpoint) in delta.endpoints.iter().enumerate() {
        if book.knows(endpoint.id.0) {
            receipt.known.push(endpoint.id);
            continue;
        }
        if attempted >= window.max_entries || crate::clock::now() >= window.deadline {
            defer_unknown(book, receipt, &delta.endpoints[index..]);
            receipt.known.extend(
                delta.endpoints[index..]
                    .iter()
                    .filter(|endpoint| book.knows(endpoint.id.0))
                    .map(|endpoint| endpoint.id),
            );
            return;
        }
        attempted += 1;
        let Some(entry) = admit_entry(io, targets, book, endpoint, source, receipt) else {
            continue;
        };
        let before = links.len();
        let started = crate::clock::now();
        let attached = attach_published_entry_with(io, targets, &entry, links);
        let spent = u64::try_from(crate::clock::elapsed(&started).as_nanos()).unwrap_or(u64::MAX);
        receipt.attach_ns_total = receipt.attach_ns_total.saturating_add(spent);
        receipt.attach_ns_max = receipt.attach_ns_max.max(spent);
        let retained = links.len() > before;
        match attached {
            Err(error) if !retained && crate::attach::is_fd_exhaustion(&error) => {
                // Descriptors ran out: nothing about this entry is wrong.
                // It stays published-unattached; it and the rest defer.
                receipt.fd_exhausted = true;
                defer_unknown(book, receipt, &delta.endpoints[index..]);
                return;
            }
            Err(error) => {
                book.fail(receipt, endpoint, format!("{error:#}"), retained);
                continue;
            }
            Ok(()) => {}
        }
        if let Err(reason) = custody() {
            let reason = format!(
                "PID custody lost after attaching entry {}: {reason}",
                entry.id
            );
            book.mark_lost(reason.clone());
            book.fail(receipt, endpoint, reason, retained);
            defer_unknown(book, receipt, &delta.endpoints[index + 1..]);
            return;
        }
        // Keymeta Task 7 (spec §17.4): info endpoints attempt one
        // return link after their entry linked.
        if let Some(kind) = entry.info_kind
            && let Some(reason) = attempt_info_return_singles(
                io,
                targets,
                links,
                book,
                endpoint,
                &entry,
                kind,
                receipt,
                window.deadline,
            )
        {
            book.fail(receipt, endpoint, reason, true);
            continue;
        }
        book.attached.insert(entry.id);
        receipt.attached.push(AttachedEndpoint {
            id: endpoint.id,
            object: endpoint.object,
            at_ns: now(),
        });
    }
}

/// The entry program of `abi`, the same choice for both backends.
pub(super) fn entry_program(abi: scopekit_elf::ElfAbi) -> &'static str {
    match abi {
        scopekit_elf::ElfAbi::Lp64 => "p11_usage_entry_lp64",
        scopekit_elf::ElfAbi::Ilp32 => "p11_usage_entry_ia32",
    }
}

/// Keymeta Task 7 (spec §17.4): the info entry program of `abi`.
pub(super) fn info_entry_program(abi: scopekit_elf::ElfAbi) -> &'static str {
    match abi {
        scopekit_elf::ElfAbi::Lp64 => "p11_info_entry_lp64",
        scopekit_elf::ElfAbi::Ilp32 => "p11_info_entry_ia32",
    }
}

/// Keymeta Task 7 (spec §17.4): info endpoints link the inventory
/// info entry pair (per ABI); every other endpoint keeps its usage
/// entry. Cold-only proof at selection time: no journal program
/// links at an info endpoint in any mode.
pub(super) fn entry_program_for(abi: scopekit_elf::ElfAbi, info_kind: Option<u8>) -> &'static str {
    if info_kind.is_some() {
        info_entry_program(abi)
    } else {
        entry_program(abi)
    }
}

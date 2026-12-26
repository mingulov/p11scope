//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture.rs

use super::*;
use std::collections::HashSet;

/// A group's key: the local object id and the entry program.
pub(super) type GroupKey = (u32, &'static str);

/// One admitted group member: its endpoint and published entry.
pub(super) type GroupMember = (AttachEndpoint, InventoryEndpoint);

/// Keymeta Task 7 Multi info returns (spec §17.4, fix8 I1, N4): an
/// info entry group attempts its return group (+G return-group
/// links) inline, before its members mark attached, so every member
/// still lands in exactly one receipt bucket. The return group
/// carries its entry group's serial (the `ReturnGroup` variant
/// distinguishes custody). EMFILE defers the group to the private
/// pending list with the named counted gap (per group) while the
/// members attach; deterministic refusals and publication failures
/// fail disclosed with links retained. Usage groups pass through
/// untouched. Returns the members to mark attached.
#[allow(clippy::too_many_arguments)]
pub(super) fn attach_info_return_group<I: InventoryLinkIo>(
    io: &mut I,
    targets: &InventoryTargets,
    links: &mut Vec<InventoryLinked<I::Link>>,
    book: &mut CaptureBook,
    receipt: &mut ExtendReceipt,
    object: u32,
    members: Vec<(AttachEndpoint, InventoryEndpoint)>,
    entry_serial: u32,
    deadline: Instant,
) -> Vec<(AttachEndpoint, InventoryEndpoint)> {
    let info: Vec<(AttachEndpoint, InventoryEndpoint)> = members
        .iter()
        .filter(|(_, entry)| entry.info_kind.is_some())
        .copied()
        .collect();
    if info.is_empty() {
        return members;
    }
    let fail_all = |book: &mut CaptureBook,
                    receipt: &mut ExtendReceipt,
                    members: &[(AttachEndpoint, InventoryEndpoint)],
                    reason: &str| {
        for (endpoint, _) in members {
            book.fail(receipt, endpoint, reason.to_string(), true);
        }
    };
    let pending_sites: Vec<PendingReturnSite> = info
        .iter()
        .map(|(endpoint, entry)| PendingReturnSite {
            endpoint: endpoint.id.0,
            file_offset: entry.file_offset,
            cookie: (u64::from(p11scope_ebpf_common::INVENTORY_COOKIE_TAG) << 32)
                | u64::from(entry.id),
            kind: entry.info_kind.unwrap_or(0),
        })
        .collect();
    if crate::clock::now() >= deadline {
        let epoch = book.info_revoked_epoch;
        book.info_return_pending
            .push_back(InfoReturnPending::Multi {
                object: info[0].0.object,
                sites: pending_sites,
                entry_serial,
                validated: 0,
                validated_epoch: epoch,
                excluded: [0; 2],
                staged: Vec::new(),
                staged_points: Vec::new(),
            });
        return members;
    }
    // Every failure path below fails the info members and returns
    // the rest (groups are homogeneous, so that is empty today):
    // one convention, so no member lands in no receipt bucket.
    let failures_out = |members: Vec<(AttachEndpoint, InventoryEndpoint)>| {
        members
            .into_iter()
            .filter(|(endpoint, _)| !info.iter().any(|(failed, _)| failed.id == endpoint.id))
            .collect()
    };
    let local = PinnedObjectId(object);
    if let Err(error) = targets.check_object(local) {
        fail_all(book, receipt, &info, &format!("{error:#}"));
        return failures_out(members);
    }
    let Some(hook) = targets.hook_file(local) else {
        fail_all(book, receipt, &info, "missing Inventory target pin");
        return failures_out(members);
    };
    let sites: Vec<(u64, u64)> = pending_sites
        .iter()
        .map(|site| (site.file_offset, site.cookie))
        .collect();
    let started = crate::clock::now();
    let attached = io.attach_return_group(InventoryGroupRequest {
        program: "p11_info_return",
        path: &hook.path(),
        sites: &sites,
    });
    let attached = attached.map(|attached| attached.unless_changed(io, &hook, sites.len()));
    let spent = u64::try_from(crate::clock::elapsed(&started).as_nanos()).unwrap_or(u64::MAX);
    receipt.attach_ns_total = receipt.attach_ns_total.saturating_add(spent);
    receipt.attach_ns_max = receipt.attach_ns_max.max(spent);
    let attach = match attached {
        Ok(attach) => attach,
        Err(scopekit_uprobe_multi::BisectHalt {
            halt: scopekit_uprobe_multi::GroupHalt::Exhausted(_),
            closed_leaves,
        }) => {
            // No return link reached custody; the members stay
            // attached (their usage entries still record) and the
            // group retries from the pending list. The capture never
            // stops: entry groups continue after this one.
            receipt.halt_closed_links += closed_leaves;
            receipt.info_return_deferred += 1;
            let epoch = book.info_revoked_epoch;
            book.info_return_pending
                .push_back(InfoReturnPending::Multi {
                    object: info[0].0.object,
                    sites: pending_sites,
                    entry_serial,
                    validated: 0,
                    validated_epoch: epoch,
                    excluded: [0; 2],
                    staged: Vec::new(),
                    staged_points: Vec::new(),
                });
            return members;
        }
        Err(scopekit_uprobe_multi::BisectHalt {
            halt: scopekit_uprobe_multi::GroupHalt::Unsupported(error),
            closed_leaves,
        }) => {
            receipt.halt_closed_links += closed_leaves;
            fail_all(
                book,
                receipt,
                &info,
                &format!("uretprobe-multi refused by the running kernel: {error}"),
            );
            return failures_out(members);
        }
    };
    // The return group carries its entry group's serial (the
    // `ReturnGroup` variant distinguishes custody): entry serials
    // are unique, so return groups never share one.
    let serial = entry_serial;
    for handle in attach.links {
        links.push(InventoryLinked {
            target: InventoryLinkIdentity::ReturnGroup(serial),
            handle,
        });
    }
    let refused: BTreeMap<usize, std::io::Error> = attach.refused.into_iter().collect();
    let mut survivors = Vec::with_capacity(info.len());
    for (index, (endpoint, entry)) in info.iter().enumerate() {
        if let Some(error) = refused.get(&index) {
            book.fail(
                receipt,
                endpoint,
                format!(
                    "attaching Inventory return {} in group {serial}: {error}",
                    entry.id
                ),
                true,
            );
            continue;
        }
        let kind = entry.info_kind.unwrap_or(0);
        if let Err(error) = io
            .publish_info_kind(entry.id, kind)
            .with_context(|| format!("publishing info kind for endpoint {}", entry.id))
        {
            book.fail(receipt, endpoint, format!("{error:#}"), true);
            continue;
        }
        survivors.push((*endpoint, *entry));
    }
    if return_group_links(links, serial) > 0 {
        receipt.groups.push(AttachGroup {
            serial,
            object: info[0].0.object,
            program: "p11_info_return",
            members: survivors.iter().map(|(endpoint, _)| endpoint.id).collect(),
            links: return_group_links(links, serial),
        });
    }
    // Usage members (none: groups are homogeneous by program) plus
    // the info survivors mark attached.
    let mut out: Vec<(AttachEndpoint, InventoryEndpoint)> = members
        .into_iter()
        .filter(|(_, entry)| entry.info_kind.is_none())
        .collect();
    out.extend(survivors);
    out
}

/// Links held under one return-group serial.
pub(super) fn return_group_links<L>(links: &[InventoryLinked<L>], serial: u32) -> usize {
    links
        .iter()
        .filter(|link| link.target == InventoryLinkIdentity::ReturnGroup(serial))
        .count()
}

/// Multi: the window's new entries are admitted (published) first, then
/// attached as immutable uprobe-multi groups, one per entry program for each
/// run of entries of one object, in the order of the delta: that order is the
/// attach set's decision (`sort_drain_order`), and a grouping by object number
/// would let a large library with a low number take the whole window. Nothing
/// here detaches, replaces, or extends an existing group: a later extend's
/// entries form new groups.
#[allow(clippy::too_many_arguments)]
pub(super) fn extend_groups_with<I: InventoryLinkIo>(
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
    // Admission: the same per-entry transaction and window as Singles.
    let mut attempted = 0usize;
    let mut admitted: Vec<(AttachEndpoint, InventoryEndpoint)> = Vec::new();
    let mut admitted_ids: HashSet<u32> = HashSet::new();
    for (index, endpoint) in delta.endpoints.iter().enumerate() {
        // An endpoint submitted twice in one delta is admitted once (the
        // Singles path finds it attached by then).
        if book.knows(endpoint.id.0) || admitted_ids.contains(&endpoint.id.0) {
            receipt.known.push(endpoint.id);
            continue;
        }
        if attempted >= window.max_entries || crate::clock::now() >= window.deadline {
            // A later copy of an entry this extend already admitted is
            // handled here (review I1): known, never also deferred, so
            // the receipt keeps exactly one bucket per entry.
            let in_extend = |endpoint: &&AttachEndpoint| {
                book.knows(endpoint.id.0) || admitted_ids.contains(&endpoint.id.0)
            };
            let rest = &delta.endpoints[index..];
            let unknown: Vec<AttachEndpoint> = rest
                .iter()
                .filter(|endpoint| !in_extend(endpoint))
                .copied()
                .collect();
            defer(receipt, &unknown);
            receipt
                .known
                .extend(rest.iter().filter(in_extend).map(|endpoint| endpoint.id));
            break;
        }
        attempted += 1;
        if let Some(entry) = admit_entry(io, targets, book, endpoint, source, receipt) {
            admitted_ids.insert(endpoint.id.0);
            admitted.push((*endpoint, entry));
        }
    }
    // Attached in links sized by `multi_link_sites` as they go. Every
    // member's binding is already published.
    let mut pending: Vec<(GroupKey, Vec<GroupMember>)> = Vec::new();
    for run in admitted.chunk_by(|(_, one), (_, next)| one.object == next.object) {
        let mut groups: BTreeMap<GroupKey, Vec<GroupMember>> = BTreeMap::new();
        for (endpoint, entry) in run {
            // Keymeta Task 7 (spec §17.4, fix8 I1): the info endpoints
            // split out of their usage groups into their own groups per
            // (object, info entry program).
            groups
                .entry((
                    entry.object.0,
                    entry_program_for(entry.abi, entry.info_kind),
                ))
                .or_default()
                .push((*endpoint, *entry));
        }
        pending.extend(groups);
    }
    pending.reverse();
    while let Some(((object, program), mut members)) = pending.pop() {
        // One link's worth; the rest of the group goes back first in line,
        // sized after this link measured its cost.
        let sites = multi_link_sites(
            source.mappers(members[0].0.object),
            book.link_ns_per_site.get(&object).copied(),
        );
        if members.len() > sites {
            let rest = members.split_off(sites);
            pending.push(((object, program), rest));
        }
        let defer_members = |receipt: &mut ExtendReceipt,
                             members: &[GroupMember],
                             rest: &[(GroupKey, Vec<GroupMember>)]| {
            let deferred: Vec<AttachEndpoint> = members
                .iter()
                .chain(rest.iter().flat_map(|(_, members)| members))
                .map(|(endpoint, _)| *endpoint)
                .collect();
            defer(receipt, &deferred);
        };
        // A published-but-unattached group retries its attach only.
        if crate::clock::now() >= window.deadline {
            defer_members(receipt, &members, &pending);
            return;
        }
        let local = PinnedObjectId(object);
        let fail_all = |book: &mut CaptureBook,
                        receipt: &mut ExtendReceipt,
                        members: &[(AttachEndpoint, InventoryEndpoint)],
                        reason: &str,
                        retained: bool| {
            for (endpoint, _) in members {
                book.fail(receipt, endpoint, reason.to_string(), retained);
            }
        };
        if let Err(error) = targets
            .check_object(local)
            .with_context(|| format!("before Inventory group of object {object}"))
        {
            fail_all(book, receipt, &members, &format!("{error:#}"), false);
            continue;
        }
        let Some(hook) = targets.hook_file(local) else {
            fail_all(
                book,
                receipt,
                &members,
                "missing Inventory target pin",
                false,
            );
            continue;
        };
        let sites: Vec<(u64, u64)> = members
            .iter()
            .map(|(_, entry)| {
                (
                    entry.file_offset,
                    (u64::from(p11scope_ebpf_common::INVENTORY_COOKIE_TAG) << 32)
                        | u64::from(entry.id),
                )
            })
            .collect();
        let started = crate::clock::now();
        let attached = io.attach_entry_group(InventoryGroupRequest {
            program,
            path: &hook.path(),
            sites: &sites,
        });
        let attached = attached.map(|attached| attached.unless_changed(io, &hook, sites.len()));
        let spent = u64::try_from(crate::clock::elapsed(&started).as_nanos()).unwrap_or(u64::MAX);
        receipt.attach_ns_total = receipt.attach_ns_total.saturating_add(spent);
        receipt.attach_ns_max = receipt.attach_ns_max.max(spent);
        // The measured per-site cost sizes this object's next link (a
        // halted attach measured nothing comparable).
        if attached.is_ok() {
            let per_site = spent / u64::try_from(sites.len()).unwrap_or(u64::MAX).max(1);
            book.link_ns_per_site.insert(object, per_site);
        }
        let attach = match attached {
            Ok(attach) => attach,
            Err(scopekit_uprobe_multi::BisectHalt {
                halt: scopekit_uprobe_multi::GroupHalt::Exhausted(_),
                closed_leaves,
            }) => {
                // No link reached custody: leaves a bisect had already
                // linked were closed by the halt and are counted, never
                // claimed absent. The members stay published-unattached
                // and they and every later group defer.
                receipt.halt_closed_links += closed_leaves;
                receipt.fd_exhausted = true;
                defer_members(receipt, &members, &pending);
                return;
            }
            Err(scopekit_uprobe_multi::BisectHalt {
                halt: scopekit_uprobe_multi::GroupHalt::Unsupported(error),
                closed_leaves,
            }) => {
                receipt.halt_closed_links += closed_leaves;
                // The backend was chosen before any producer existed; a
                // kernel refusing it now fails the group, never silently
                // falls back (no fresh object after observations).
                fail_all(
                    book,
                    receipt,
                    &members,
                    &format!("uprobe-multi refused by the running kernel: {error}"),
                    false,
                );
                continue;
            }
        };
        let serial = u32::try_from(book.groups.len()).unwrap_or(u32::MAX);
        let before = links.len();
        // Custody first, before any post-acquisition check can fail.
        for handle in attach.links {
            links.push(InventoryLinked {
                target: InventoryLinkIdentity::EntryGroup(serial),
                handle,
            });
        }
        let retained = links.len() > before;
        let refused: BTreeMap<usize, std::io::Error> = attach.refused.into_iter().collect();
        // Every site refused and no link: a target that died since the
        // extend's custody check refuses every site (ESRCH). Name that,
        // not the per-site errno (review I2).
        if !retained
            && !refused.is_empty()
            && let Err(reason) = custody()
        {
            let reason = format!("PID custody lost before group {serial} could attach: {reason}");
            book.mark_lost(reason.clone());
            fail_all(book, receipt, &members, &reason, false);
            defer_members(receipt, &[], &pending);
            return;
        }
        let mut accepted = Vec::with_capacity(members.len());
        for (index, (endpoint, entry)) in members.iter().enumerate() {
            match refused.get(&index) {
                Some(error) => book.fail(
                    receipt,
                    endpoint,
                    format!(
                        "attaching Inventory entry {} in group {serial}: {error}",
                        entry.id
                    ),
                    false,
                ),
                None => accepted.push((*endpoint, *entry)),
            }
        }
        let post = links[before..]
            .iter()
            .find_map(|link| io.attachment_error(&link.handle))
            .map(|error| anyhow::anyhow!(error))
            .map_or_else(
                || {
                    targets
                        .check_object(local)
                        .with_context(|| format!("during Inventory group {serial} attachment"))
                },
                Err,
            );
        if retained {
            book.groups.push(AttachGroup {
                serial,
                object: members[0].0.object,
                program,
                members: accepted.iter().map(|(endpoint, _)| endpoint.id).collect(),
                links: links.len() - before,
            });
            receipt.groups.push(book.groups.last().unwrap().clone());
        }
        if let Err(error) = post {
            // Every accepted member fails; the group's links stay owned
            // until stop closes them whole.
            fail_all(book, receipt, &accepted, &format!("{error:#}"), retained);
            continue;
        }
        if accepted.is_empty() {
            continue;
        }
        if let Err(reason) = custody() {
            let reason = format!("PID custody lost after attaching group {serial}: {reason}");
            book.mark_lost(reason.clone());
            fail_all(book, receipt, &accepted, &reason, retained);
            defer_members(receipt, &[], &pending);
            return;
        }
        // Keymeta Task 7 (spec §17.4): info entry groups attempt
        // their return group inline, before members mark attached.
        let accepted = attach_info_return_group(
            io,
            targets,
            links,
            book,
            receipt,
            object,
            accepted,
            serial,
            window.deadline,
        );
        if accepted.is_empty() {
            continue;
        }
        let at_ns = now();
        for (endpoint, entry) in accepted {
            book.attached.insert(entry.id);
            receipt.attached.push(AttachedEndpoint {
                id: endpoint.id,
                object: endpoint.object,
                at_ns,
            });
        }
    }
}

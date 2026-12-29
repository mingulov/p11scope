//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/coverage.rs

use super::*;

owned_state! {
    /// Attach deferrals waiting for the stop-time fold.
    pub(crate) struct DeferralFolds {
        /// Per-module attach-deferral fold inputs (`None`: endpoints no
        /// module claims), accumulated as receipts stage deferral gaps and
        /// consumed once by the stop-time fold. Bounded: one entry per
        /// module with a deferral, one id per deferred endpoint.
        deferral_folds: BTreeMap<Option<AttachModuleKey>, DeferralFold>,
        /// Union of every fold's deferred ids, maintained with each insert
        /// and cleared with the stop-time take: the stop-backlog drain's
        /// already-folded probe is one indexed lookup, never a scan over
        /// the folds. Bounded like the folds themselves.
        folded_deferral_ids: BTreeSet<EndpointId>,
        /// Stop-backlog endpoint ids awaiting the fold, stashed by the
        /// terminal note and drained [`STOP_BACKLOG_IDS_PER_DRAIN`] per
        /// call (popped from the end; fold order is irrelevant — folds are
        /// sets). Bounded by the endpoint demand; empty except between the
        /// note and the completed drain.
        stop_backlog_pending: Vec<EndpointId>,
    }
}

impl DeferralFolds {
    pub(crate) fn new() -> Self {
        Self {
            deferral_folds: BTreeMap::new(),
            folded_deferral_ids: BTreeSet::new(),
            stop_backlog_pending: Vec::new(),
        }
    }
}

/// O1 endpoint evidence: failed endpoints make their module undercount.
/// Pinned verbatim: the oracle matches this subject.
pub(in crate::discovery::engine::inventory_coordinator) const PARTIAL_ATTACH_SUBJECT: &str =
    "native endpoint attach failed";

/// O1 endpoint evidence: deferred endpoints make their module undercount
/// exactly like failed ones, but a deferral is not a failure — the
/// endpoint attaches on a later pass — so deferrals stage under their
/// own subject, never the failure one. Pinned verbatim: the oracle
/// matches this subject for the attach drain and COUNT-EXACT, and
/// concise folds this subject's rows under the stop-time summaries.
pub(crate) const DEFERRED_ATTACH_SUBJECT: &str = "native endpoint attach deferred";

/// True for a per-receipt deferral gap reason: the live backlog rows
/// the drain gate reads and concise folds under the stop-time
/// summary. Pinned verbatim by the fold tests; keep in step with the
/// per-receipt template in `note_partial_attach`.
pub(crate) fn is_deferral_receipt_reason(reason: &str) -> bool {
    reason.contains("still deferred when the receipt closed")
}

/// True for a stop-time folded deferral summary reason: concise
/// groups the module's per-receipt rows under it. Pinned verbatim by
/// the fold tests; keep in step with the summary templates in
/// `fold_deferred_attach_gaps`.
pub(crate) fn is_deferral_folded_reason(reason: &str) -> bool {
    reason.starts_with("attach finished late:") || reason.starts_with("attach unfinished at stop:")
}

/// One stop-time deferral summary input: how many scan-pass receipts
/// deferred for the key, the peak per-pass deferral, and every
/// endpoint id ever deferred for it (activation receipts fold ids
/// without counting as passes). The summary splits the key's own ids
/// into attached, failed and still deferred, so each deferred endpoint
/// counts exactly once under the module it deferred for.
#[derive(Debug, Default)]
pub(crate) struct DeferralFold {
    pub(in crate::discovery::engine::inventory_coordinator) passes: u32,
    max_deferred: usize,
    pub(in crate::discovery::engine::inventory_coordinator) deferred_ids: BTreeSet<EndpointId>,
}

/// Stop-backlog fold credit (INV-2, 64 units per credit, never raised):
/// endpoint ids one drain call folds into the deferral folds. The
/// cooperative stop drains one credit per step and resumes on the next
/// step until the stash is empty; the blocking stop loops the same
/// credit. Each id costs one indexed folded-probe plus one indexed
/// owner lookup; an id several modules claim fans out to each of them,
/// and total fanout is bounded by the recorded membership table (a
/// small multiple of the endpoint budget, and no admission runs
/// between drain slices), so a credit is bounded work.
const STOP_BACKLOG_IDS_PER_DRAIN: usize = 64;

/// Inserts one deferred endpoint id under every module claiming it
/// (or the run-wide fold when none does), and records it in the
/// folded union. Pass receipts and the stop-backlog drain share this
/// so both attribute identically; the stop summary splits each fold's
/// own ids, never reattributed.
fn fold_deferred_id(
    folds: &mut BTreeMap<Option<AttachModuleKey>, DeferralFold>,
    folded_ids: &mut BTreeSet<EndpointId>,
    attach_set: &InventoryAttachSet,
    id: EndpointId,
) {
    let owners: Vec<AttachModuleKey> = attach_set.modules_with_member(id).cloned().collect();
    if owners.is_empty() {
        folds.entry(None).or_default().deferred_ids.insert(id);
    } else {
        for key in owners {
            folds.entry(Some(key)).or_default().deferred_ids.insert(id);
        }
    }
    folded_ids.insert(id);
}

/// The caller-registry key for an attach-set module key (O1 gap
/// attribution, mid-run and folded alike): one spelling, so the folded
/// gap can only attribute where the per-receipt gaps did.
fn attach_module_registry_key(key: &AttachModuleKey) -> ModuleKey {
    ModuleKey::physical(
        key.object.device.major,
        key.object.device.minor,
        key.object.inode,
        Some(key.sha256.clone()),
        "",
    )
}

/// Gap subject for a caller the departed fold defers: over one
/// window's member budget, so no pass can reserve it. Pinned verbatim
/// by the admission-table test below.
pub(crate) const FOLD_DEFERRED_OVERSIZED_SUBJECT: &str =
    "fold deferred: caller exceeds one pass's fold budget";

/// Gap reason for a deferred oversized fold: constant, so every
/// deferral of one caller folds into its row's repeats. Pinned
/// verbatim by the admission-table test below.
pub(crate) const FOLD_DEFERRED_OVERSIZED_REASON: &str = "the retired caller and its evidence remain in inventory as unfolded rows; the fold retries next pass";

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Stop-time deferral summaries: one appended gap per key with
    /// deferrals (one per module, plus one run-wide gap for endpoints
    /// no module claims), carrying the distinct deferred total, the
    /// pass count and the stop outcome. Each summary attributes where
    /// its receipts did: the fold's own deferred ids split into
    /// attached, failed (sticky) and still deferred, never
    /// reattributed by fold-time membership, so every deferred
    /// endpoint counts exactly once under the module it deferred
    /// for, and "all attached by stop" reads only when none failed
    /// and none is still deferred. The per-receipt rows stay:
    /// gaps and the event stream stay append-only, and concise folds
    /// each module's rows under its summary at render time. Silent
    /// when no receipt ever deferred. True when anything staged, so
    /// the tail can publish it. Runs once, from
    /// [`Self::end_capture_coverage`].
    pub(super) fn fold_deferred_attach_gaps(&mut self) -> bool {
        if self.deferral.deferral_folds.is_empty() {
            return false;
        }
        let folds = std::mem::take(&mut self.deferral.deferral_folds);
        self.deferral.folded_deferral_ids.clear();
        let Some(capture) = self.coverage.capture.as_ref() else {
            return false;
        };
        let mut staged = false;
        for (key, fold) in &folds {
            // Each deferred endpoint lands in exactly one outcome:
            // failed (sticky, so it wins over any stale attach stamp),
            // else attached, else still deferred at stop.
            let (mut attached, mut failed, mut still) = (0usize, 0usize, 0usize);
            for id in &fold.deferred_ids {
                if capture.failed.contains(id) {
                    failed += 1;
                } else if capture.attached_at.contains_key(id) {
                    attached += 1;
                } else {
                    still += 1;
                }
            }
            let total = fold.deferred_ids.len();
            let scope = if key.is_some() {
                String::new()
            } else {
                " with no recorded module".to_string()
            };
            // Stop-only folds (the stop note folded ids no pass receipt
            // ever deferred) name no pass span and no per-pass peak: no
            // pass measured them.
            let span = if fold.passes == 0 {
                "deferred at stop".to_string()
            } else if fold.passes == 1 {
                "deferred over 1 pass".to_string()
            } else {
                format!("deferred over {} passes", fold.passes)
            };
            // The distinct total is exact; the per-pass peak rides
            // beside it only when it differs (non-nested patterns),
            // so the line stays truthful either way.
            let mut outcome = Vec::new();
            if fold.passes > 0 && fold.max_deferred != total {
                outcome.push(format!("peak {} in one pass", fold.max_deferred));
            }
            let finished = failed == 0 && still == 0;
            if finished {
                outcome.push("all attached by stop".to_string());
            } else {
                // Only the non-zero outcomes are named; they sum to
                // the distinct total.
                if attached > 0 {
                    outcome.push(format!("{attached} attached by stop"));
                }
                if failed > 0 {
                    outcome.push(format!("{failed} failed to attach"));
                }
                if still > 0 {
                    outcome.push(format!("{still} still deferred at stop"));
                }
            }
            let head = if finished {
                "attach finished late"
            } else {
                "attach unfinished at stop"
            };
            let reason = format!(
                "{head}: {total} endpoint(s){scope} {span} ({}); counted uses are lower bounds",
                outcome.join("; "),
            );
            match key.as_ref().map(attach_module_registry_key) {
                Some(registry_key) => self.registry.record_gap_for_key(
                    None,
                    registry_key,
                    None,
                    DEFERRED_ATTACH_SUBJECT.into(),
                    reason,
                    None,
                ),
                None => self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: DEFERRED_ATTACH_SUBJECT.into(),
                    reason,
                    budget: None,
                    units: None,
                }),
            }
            staged = true;
        }
        staged
    }

    /// O1 endpoint evidence: one gap per cause per module with new
    /// failures or deferrals in this receipt. Failed endpoints are
    /// sticky (never retried — bounded: every failed endpoint lands in
    /// exactly one receipt) and keep the failure subject; deferred
    /// endpoints are retried, but the deferral window's calls never
    /// come back, so the gap is sticky too even when a later receipt
    /// attaches the endpoint — under the deferral subject, never the
    /// failure one. Failed or deferred members make the module
    /// undercount, so its counted uses are lower bounds; the oracle
    /// withholds COUNT-EXACT over it (explicitly nonqualifying).
    /// Endpoints no module claims (evicted before the receipt) report
    /// run-wide. The subject and reason shapes are pinned verbatim:
    /// the oracle matches them. At stop each module's per-receipt
    /// deferral gaps gain one appended summary; concise folds the
    /// rows under it at render time. Every receipt kind stages rows
    /// and folds ids; only scan-pass receipts bump the pass span and
    /// per-pass peak (the activation receipt is not a scan pass).
    pub(super) fn note_partial_attach(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        // Deferred endpoints dedupe: a receipt may carry the same
        // endpoint twice across its defer calls.
        let deferred: BTreeSet<EndpointId> = receipt
            .deferred
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id)
            .collect();
        if receipt.failed.is_empty() && deferred.is_empty() {
            return;
        }
        let Some(capture) = self.coverage.capture.as_mut() else {
            return;
        };
        // Only scan-pass receipts count toward the pass span and peak.
        let count_pass = matches!(kind, ReceiptKind::Pass);
        let mut by_module: BTreeMap<AttachModuleKey, (usize, BTreeSet<EndpointId>)> =
            BTreeMap::new();
        let mut unclaimed = (0usize, BTreeSet::new());
        // The one cause that the user can do something about.
        let unsafe_to_link = scopekit_uprobe_multi::UnsafeToClose.to_string();
        let mut out_of_reach = BTreeSet::new();
        for failed in &receipt.failed {
            let owners: Vec<AttachModuleKey> = self
                .attach_set
                .modules_with_member(failed.id)
                .cloned()
                .collect();
            if owners.is_empty() {
                unclaimed.0 += 1;
            } else {
                for key in owners {
                    if failed.reason.contains(&unsafe_to_link) {
                        out_of_reach.insert(key.clone());
                    }
                    by_module.entry(key).or_default().0 += 1;
                }
            }
        }
        for id in &deferred {
            let owners: Vec<AttachModuleKey> =
                self.attach_set.modules_with_member(*id).cloned().collect();
            if owners.is_empty() {
                unclaimed.1.insert(*id);
            } else {
                for key in owners {
                    by_module.entry(key).or_default().1.insert(*id);
                }
            }
        }
        for (key, (failed_here, deferred_here)) in by_module {
            let (total, failed_total) = match self.attach_set.module_members(&key) {
                Some(ModuleMembers::Known(members)) => (
                    members.len(),
                    members
                        .iter()
                        .filter(|id| capture.failed.contains(id))
                        .count(),
                ),
                // Unrecorded membership: no cumulative total exists, so
                // the reason carries this receipt's new failures.
                _ => (0, failed_here),
            };
            let registry_key = attach_module_registry_key(&key);
            if failed_total > 0 {
                let mut parts = Vec::new();
                if total > 0 {
                    parts.push(format!(
                        "{failed_total} of {total} endpoints failed to attach (sticky, never retried)"
                    ));
                } else {
                    parts.push(format!(
                        "{failed_total} endpoints failed to attach (sticky, never retried)"
                    ));
                }
                parts.push("counted uses are lower bounds".to_string());
                if out_of_reach.contains(&key) {
                    parts.push(unsafe_to_link.clone());
                }
                // Keyed (F3-04): the module may be staged-but-uncommitted
                // (first-discovered this pass — receipts run pre-commit),
                // so the ID resolves at publication, after its mapping
                // commits, instead of reporting run-wide.
                self.registry.record_gap_for_key(
                    None,
                    registry_key.clone(),
                    None,
                    PARTIAL_ATTACH_SUBJECT.into(),
                    parts.join("; "),
                    None,
                );
            }
            if !deferred_here.is_empty() {
                let deferred_here_count = deferred_here.len();
                self.registry.record_gap_for_key(
                    None,
                    registry_key,
                    None,
                    DEFERRED_ATTACH_SUBJECT.into(),
                    format!(
                        "{deferred_here_count} endpoint(s) still deferred when the receipt closed; \
                         counted uses are lower bounds"
                    ),
                    None,
                );
                if count_pass {
                    let fold = self.deferral.deferral_folds.entry(Some(key)).or_default();
                    fold.passes += 1;
                    fold.max_deferred = fold.max_deferred.max(deferred_here_count);
                }
                for id in &deferred_here {
                    fold_deferred_id(
                        &mut self.deferral.deferral_folds,
                        &mut self.deferral.folded_deferral_ids,
                        &self.attach_set,
                        *id,
                    );
                }
            }
        }
        let (unclaimed_failed, unclaimed_deferred) = unclaimed;
        if unclaimed_failed > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: PARTIAL_ATTACH_SUBJECT.into(),
                reason: format!(
                    "{unclaimed_failed} endpoint(s) with no recorded module failed to attach \
                     (sticky, never retried); counted uses are lower bounds"
                ),
                budget: None,
                units: None,
            });
        }
        if !unclaimed_deferred.is_empty() {
            let unclaimed_deferred_count = unclaimed_deferred.len();
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: DEFERRED_ATTACH_SUBJECT.into(),
                reason: format!(
                    "{unclaimed_deferred_count} endpoint(s) with no recorded module still deferred \
                     when the receipt closed; counted uses are lower bounds"
                ),
                budget: None,
                units: None,
            });
            if count_pass {
                let fold = self.deferral.deferral_folds.entry(None).or_default();
                fold.passes += 1;
                fold.max_deferred = fold.max_deferred.max(unclaimed_deferred_count);
            }
            for id in &unclaimed_deferred {
                fold_deferred_id(
                    &mut self.deferral.deferral_folds,
                    &mut self.deferral.folded_deferral_ids,
                    &self.attach_set,
                    *id,
                );
            }
        }
    }

    /// Stashes the lane backlog still deferred when the stop lands for
    /// the paced fold below. The stash itself is a linear move; the
    /// per-id folded-probe and attribution run in the drain, one
    /// [`STOP_BACKLOG_IDS_PER_DRAIN`] credit per call, so no single
    /// stop step scans the backlog. Dropped (not stashed) without
    /// capture: an abandoned capture stages no deferral accounting.
    pub(crate) fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        if self.coverage.capture.is_none() {
            return;
        }
        self.deferral
            .stop_backlog_pending
            .extend(backlog.endpoints.iter().map(|endpoint| endpoint.id));
    }

    /// Folds up to one credit of stashed stop-backlog ids, skipping ids
    /// a receipt already folded (their original attribution stands,
    /// even if membership changed since). True while ids remain: the
    /// cooperative stop resumes on its next step, the blocking stop
    /// loops, and both finish before `end_capture_coverage` consumes
    /// the folds. Each id costs one indexed folded-probe plus one
    /// indexed owner lookup, fanning out to every module currently
    /// claiming it.
    pub(crate) fn drain_stop_backlog(&mut self) -> bool {
        for _ in 0..STOP_BACKLOG_IDS_PER_DRAIN {
            let Some(id) = self.deferral.stop_backlog_pending.pop() else {
                break;
            };
            if !self.deferral.folded_deferral_ids.contains(&id) {
                fold_deferred_id(
                    &mut self.deferral.deferral_folds,
                    &mut self.deferral.folded_deferral_ids,
                    &self.attach_set,
                    id,
                );
            }
        }
        !self.deferral.stop_backlog_pending.is_empty()
    }
}

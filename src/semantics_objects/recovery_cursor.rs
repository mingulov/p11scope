//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The bounded recovery cursors: sliced voids, deferred adapter
//! rejections and model domain retirements.
//!
//! This module holds no journal adapter and no model: it drives them only
//! through [`JournalLeaves`] and [`ModelLeaves`], whose fields are private
//! to their owning modules and whose leaf accessors each consume a
//! [`Paid`](super::credit::Paid) unit (or a probe-minted claim decision). Every phase here is a
//! resumable cursor: it debits before each read, yields with its resume
//! position when the slice is spent, and persists a read that awaits its
//! claim decision (and a decided verdict that awaits its unit), so one
//! slice never needs more than one probe's worth of credit to progress.

use std::collections::{BTreeMap, BTreeSet};

use super::credit::Credit;
use super::journal::leaves::{
    ClaimProbe, ClaimsStep, Classified, DoomOpen, JournalLeaves, PreserveRead, RefusedDrop,
    S1DisposePaid, S1Subject, WipeOpen,
};
use super::journal::{
    CallIdentity, CheckedRead, JournalDomainKey, JournalNativeKey, PreservedBasis, ScopedRecovery,
    ScopedRecoveryPhase, StagingLedger, StopVisit,
};
use super::state::{
    DetachedAfter, DomainRetirement, ModelLeaves, PendingAfter, RetireKind, RetireStage,
};
use super::{ObjectDomain, ObjectEffects};

mod slices;
use slices::*;

/// Advance one domain retirement by at most the credit's units, one
/// model row per unit. Stage changes that read no row are free. Returns
/// true when it completed.
pub(in crate::semantics_objects) fn retire_step(
    model: &mut ModelLeaves<'_>,
    ledger: &mut StagingLedger,
    retirement: &mut DomainRetirement,
    effects: &mut ObjectEffects,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        match retirement.stage {
            RetireStage::Done => return true,
            RetireStage::DeferredPending(_) | RetireStage::DeferredDetached(_)
                if !model.deferred_owed(retirement) =>
            {
                retirement.stage = RetireStage::Bindings;
                continue;
            }
            RetireStage::Releases if !model.releases_owed() => {
                retirement.stage = RetireStage::Finish;
                continue;
            }
            _ => {}
        }
        let Some(paid) = credit.pay() else {
            return false;
        };
        retirement.stage = match retirement.stage {
            RetireStage::Start => {
                if model.start(retirement, effects, paid) {
                    RetireStage::Views(None)
                } else {
                    RetireStage::Done
                }
            }
            RetireStage::Views(after) => {
                match model.retire_next_view(retirement, after, effects, paid) {
                    Some(key) => RetireStage::Views(Some(key)),
                    None => RetireStage::Sessions {
                        after: None,
                        clearing: None,
                    },
                }
            }
            RetireStage::Sessions {
                after,
                clearing: None,
            } => match model.next_live_session(retirement.domain, after, paid) {
                Some(session) => RetireStage::Sessions {
                    after,
                    clearing: Some(session),
                },
                None => RetireStage::DeferredPending(PendingAfter::default()),
            },
            RetireStage::Sessions {
                after,
                clearing: Some((handle, session)),
            } => {
                if model.clear_or_end_session(retirement, session, effects, paid) {
                    RetireStage::Sessions {
                        after: Some(handle),
                        clearing: None,
                    }
                } else {
                    RetireStage::Sessions {
                        after,
                        clearing: Some((handle, session)),
                    }
                }
            }
            RetireStage::DeferredPending(after) => {
                match model.deferred_pending_step(retirement, after, paid) {
                    Some(next) => RetireStage::DeferredPending(next),
                    None => RetireStage::DeferredDetached(DetachedAfter::default()),
                }
            }
            RetireStage::DeferredDetached(after) => {
                match model.deferred_detached_step(retirement, after, paid) {
                    Some(next) => RetireStage::DeferredDetached(next),
                    None => RetireStage::Bindings,
                }
            }
            RetireStage::Bindings => {
                if model.clear_next_binding(retirement.domain, paid) {
                    RetireStage::Bindings
                } else {
                    match retirement.kind {
                        RetireKind::Abandon => RetireStage::FenceCalls(None),
                        RetireKind::Void(_) => RetireStage::Releases,
                    }
                }
            }
            RetireStage::FenceCalls(after) => {
                match model.fence_next_call(retirement.domain, after, paid) {
                    Some(key) => RetireStage::FenceCalls(Some(key)),
                    None => RetireStage::RemoveCalls(None),
                }
            }
            RetireStage::RemoveCalls(after) => {
                match model.remove_next_call(retirement.domain, after, ledger, paid) {
                    Some(key) => RetireStage::RemoveCalls(Some(key)),
                    None => RetireStage::Releases,
                }
            }
            RetireStage::Releases => {
                model.release_next_deferred(ledger, paid);
                RetireStage::Releases
            }
            RetireStage::Finish => {
                model.finish(retirement, effects, ledger, paid);
                RetireStage::Done
            }
            RetireStage::Done => RetireStage::Done,
        };
    }
}

/// Drive the recovery's standing model retirement, if any, under the
/// slice. Returns true when none stands (or it just completed).
fn drive_retirement(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    credit: &mut Credit<'_>,
) -> bool {
    let Some(retirement) = recovery.model_retire.as_mut() else {
        return true;
    };
    let done = retire_step(
        model,
        journal.ledger(),
        retirement,
        &mut recovery.effects,
        credit,
    );
    if done {
        recovery.model_retire = None;
    }
    done
}

/// Run one slice of a recovery. Returns true when the recovery completed.
pub(in crate::semantics_objects) fn run_slice(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    credit: &mut Credit<'_>,
) -> bool {
    if credit.left() == 0 {
        return false;
    }
    loop {
        let finished = match recovery.phase {
            ScopedRecoveryPhase::LostKeys { after } => lost_keys(journal, recovery, after, credit),
            ScopedRecoveryPhase::ClassifyOpen { after } => {
                classify_open(journal, recovery, after, credit)
            }
            ScopedRecoveryPhase::ClassifyRefused { index } => {
                classify_refused(journal, recovery, index, credit)
            }
            ScopedRecoveryPhase::Preserve { after } => preserve(journal, recovery, after, credit),
            ScopedRecoveryPhase::PreserveTaint { after } => {
                preserve_taint(journal, recovery, after, credit)
            }
            ScopedRecoveryPhase::PreserveDoom { after } => {
                preserve_doom(journal, model, recovery, after, credit)
            }
            ScopedRecoveryPhase::OverflowDrain => overflow_drain(journal, recovery, credit),
            ScopedRecoveryPhase::TaintDrainOpen { after } => {
                taint_drain_open(journal, recovery, after, credit)
            }
            ScopedRecoveryPhase::TaintDrainRefused { read, write } => {
                taint_drain_refused(journal, recovery, read, write, credit)
            }
            ScopedRecoveryPhase::Fence { after } => fence(journal, model, recovery, after, credit),
            ScopedRecoveryPhase::FenceAll { after } => {
                fence_all(journal, model, recovery, after, credit)
            }
            ScopedRecoveryPhase::WipeOpen { after } => wipe_open(journal, recovery, after, credit),
            ScopedRecoveryPhase::WipeRefused { read, write } => {
                wipe_refused(journal, recovery, read, write, credit)
            }
            ScopedRecoveryPhase::StopOpen { after } => stop_open(journal, recovery, after, credit),
            ScopedRecoveryPhase::StopRefused { index } => {
                stop_refused(journal, recovery, index, credit)
            }
            ScopedRecoveryPhase::StopKeys { after, visiting } => {
                stop_keys(journal, model, recovery, after, visiting, credit)
            }
            ScopedRecoveryPhase::StopClear => stop_clear(journal, recovery, credit),
            ScopedRecoveryPhase::ScopeAll { after } => scope_all(journal, recovery, after, credit),
            ScopedRecoveryPhase::DoomOpen { after } => doom_open(journal, recovery, after, credit),
            ScopedRecoveryPhase::DoomRefused { read, write } => {
                doom_refused(journal, recovery, read, write, credit)
            }
            ScopedRecoveryPhase::RawKeys { after } => {
                raw_keys(journal, model, recovery, after, credit)
            }
            ScopedRecoveryPhase::RawOpen { after } => raw_open(journal, recovery, after, credit),
            ScopedRecoveryPhase::RawRefused { read, write } => {
                raw_refused(journal, recovery, read, write, credit)
            }
            ScopedRecoveryPhase::RawClaims { after, current } => {
                raw_claims(journal, recovery, after, current, credit)
            }
            ScopedRecoveryPhase::S1Subjects { after } => {
                s1_subjects(journal, recovery, after, credit)
            }
            ScopedRecoveryPhase::S1Tainted { after } => {
                s1_tainted(journal, recovery, after, credit)
            }
            ScopedRecoveryPhase::S1Refuse { after } => {
                s1_refuse(journal, model, recovery, after, credit)
            }
            ScopedRecoveryPhase::S1Dispose { after } => {
                s1_dispose(journal, recovery, after, credit)
            }
            ScopedRecoveryPhase::Retire => {
                if drive_retirement(journal, model, recovery, credit) {
                    recovery.phase = ScopedRecoveryPhase::Done;
                    true
                } else {
                    false
                }
            }
            ScopedRecoveryPhase::Done => {
                journal.finish(recovery.mode, recovery.stream, recovery.upper);
                return true;
            }
        };
        if !finished || credit.left() == 0 {
            return false;
        }
    }
}

fn classify_open(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let (native, class) = match recovery.check.take() {
            Some(read) => (
                read.native.expect("checked open"),
                Classified::Check(read.shape),
            ),
            None => {
                let Some(paid) = credit.pay() else {
                    recovery.phase = ScopedRecoveryPhase::ClassifyOpen { after };
                    return false;
                };
                let Some(read) = journal.classify_open(after, recovery, paid) else {
                    recovery.phase = ScopedRecoveryPhase::ClassifyRefused { index: 0 };
                    return true;
                };
                read
            }
        };
        let wipe = match class {
            Classified::Keep => false,
            Classified::Wipe => true,
            // A claim set too large to decide wipes (fail closed: the
            // named loss, never a stuck recovery).
            Classified::Check(shape) => {
                match journal.claim_probe(&shape, None, &mut recovery.deposit, credit) {
                    ClaimProbe::Fits(paid) => {
                        !journal.healthy_claimant(&shape, &recovery.scope.domains, paid)
                    }
                    ClaimProbe::Never => true,
                    ClaimProbe::Yield => {
                        recovery.check = Some(CheckedRead::open(native, shape));
                        recovery.phase = ScopedRecoveryPhase::ClassifyOpen { after };
                        return false;
                    }
                }
            }
        };
        if wipe {
            recovery.wiped_open.insert(native);
        }
        after = Some(native);
    }
}

fn classify_refused(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut index: usize,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let (identity, class) = match recovery.check.take() {
            Some(read) => (
                read.identity.expect("checked refused"),
                Classified::Check(read.shape),
            ),
            None => {
                let Some(paid) = credit.pay() else {
                    recovery.phase = ScopedRecoveryPhase::ClassifyRefused { index };
                    return false;
                };
                let Some(read) = journal.classify_refused(index, recovery, paid) else {
                    recovery.phase = ScopedRecoveryPhase::Preserve { after: None };
                    return true;
                };
                read
            }
        };
        let wipe = match class {
            Classified::Keep => false,
            Classified::Wipe => true,
            Classified::Check(shape) => {
                match journal.claim_probe(&shape, None, &mut recovery.deposit, credit) {
                    ClaimProbe::Fits(paid) => {
                        !journal.healthy_claimant(&shape, &recovery.scope.domains, paid)
                    }
                    ClaimProbe::Never => true,
                    ClaimProbe::Yield => {
                        recovery.check = Some(CheckedRead::refused(identity, shape));
                        recovery.phase = ScopedRecoveryPhase::ClassifyRefused { index };
                        return false;
                    }
                }
            }
        };
        if wipe {
            recovery.wiped_refused.insert(identity);
        }
        index += 1;
    }
}

/// Decide preservation for wiped opens past the cursor: every erased
/// unbounded abandonment names its doomed incarnation or its tainted
/// image, against one fixed per-image liveness basis. Decisions collect
/// only; a separate bounded pass applies them.
fn preserve(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut decided: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(native) = next_member(&recovery.wiped_open, decided) else {
            recovery.phase = ScopedRecoveryPhase::PreserveTaint { after: None };
            return true;
        };
        // The entry's read and disposal decision persist across yields.
        let (image, shape, capable) = match recovery.decided.take() {
            Some(read) => (read.image, read.shape, read.capable),
            None => {
                let read = match recovery.check.take() {
                    Some(read) => PreserveRead::Check {
                        shape: read.shape,
                        function: read.function,
                        image: read.image,
                        capable: read.capable,
                    },
                    None => {
                        let Some(paid) = credit.pay() else {
                            recovery.phase = ScopedRecoveryPhase::Preserve { after: decided };
                            return false;
                        };
                        journal.preserve_read(native, paid)
                    }
                };
                match read {
                    PreserveRead::Settled => {
                        decided = Some(native);
                        continue;
                    }
                    PreserveRead::Unbounded {
                        image,
                        shape,
                        capable,
                    } => (image, shape, capable),
                    PreserveRead::Check {
                        shape,
                        function,
                        image,
                        capable,
                    } => {
                        // Undecidable disposal keeps the doom (fail closed).
                        let disposes = match journal.claim_probe(
                            &shape,
                            None,
                            &mut recovery.deposit,
                            credit,
                        ) {
                            ClaimProbe::Fits(paid) => {
                                journal.queued_returns_neutral(&shape, function, paid)
                            }
                            ClaimProbe::Never => false,
                            ClaimProbe::Yield => {
                                recovery.check = Some(CheckedRead::preserve(
                                    native, shape, function, image, capable,
                                ));
                                recovery.phase = ScopedRecoveryPhase::Preserve { after: decided };
                                return false;
                            }
                        };
                        if disposes {
                            decided = Some(native);
                            continue;
                        }
                        (image, shape, capable)
                    }
                }
            }
        };
        recovery.decided = Some(CheckedRead::preserve(native, shape, 0, image, capable));
        if !basis_step(journal, &mut recovery.preserve_basis, image, credit) {
            recovery.phase = ScopedRecoveryPhase::Preserve { after: decided };
            return false;
        }
        let basis = recovery
            .preserve_basis
            .get(&image)
            .expect("completed basis");
        let (doomed, tainted) = if basis.live.len() >= 2 {
            // A shared image's decision reads the identity's claims; one
            // that can never fit one credit taints the image (a counted,
            // named loss).
            match journal.claim_probe(&shape, None, &mut recovery.deposit, credit) {
                ClaimProbe::Yield => {
                    recovery.phase = ScopedRecoveryPhase::Preserve { after: decided };
                    return false;
                }
                ClaimProbe::Never => (Vec::new(), true),
                ClaimProbe::Fits(paid) => {
                    let claimants = journal.claimants_live_in(&shape, &basis.live, paid);
                    let tainted = claimants.is_empty();
                    (claimants, tainted)
                }
            }
        } else {
            // A sole or keyless image decides from the completed basis
            // alone; the decision still costs its unit. A basis that
            // completed on the slice's last unit yields here and decides
            // next slice (never an underflow).
            let Some(paid) = credit.pay() else {
                recovery.phase = ScopedRecoveryPhase::Preserve { after: decided };
                return false;
            };
            drop(paid);
            match basis.live.len() {
                1 => (basis.live.iter().copied().collect(), false),
                _ => (Vec::new(), !basis.keyed),
            }
        };
        recovery.decided = None;
        if tainted {
            recovery.preserve_taint.insert(image);
        }
        if capable {
            // A doom grounded in any capable frame never mints past
            // it; only an exit-grounded doom does.
            recovery
                .preserve_doomed_capable
                .extend(doomed.iter().copied());
        }
        recovery.preserve_doomed.extend(doomed);
        decided = Some(native);
    }
}

/// Advance one image's preservation basis: first touch freezes the
/// key-list membership and extent (one unit), then each examined key
/// (one unit) appends when live. Returns true when it completed.
fn basis_step(
    journal: &JournalLeaves<'_>,
    bases: &mut BTreeMap<(u64, u64), PreservedBasis>,
    image: (u64, u64),
    credit: &mut Credit<'_>,
) -> bool {
    if let std::collections::btree_map::Entry::Vacant(slot) = bases.entry(image) {
        let Some(paid) = credit.pay() else {
            return false;
        };
        let (keyed, frozen_len) = journal.image_key_extent(image, paid);
        slot.insert(PreservedBasis::frozen(keyed, frozen_len));
    }
    let basis = bases.get_mut(&image).expect("basis");
    while !basis.done {
        if basis.next >= basis.frozen_len {
            basis.done = true;
            break;
        }
        let Some(paid) = credit.pay() else {
            return false;
        };
        if let Some((key, live)) = journal.image_key_at(image, basis.next, paid)
            && live
        {
            basis.live.insert(key);
        }
        basis.next += 1;
    }
    true
}

fn preserve_taint(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<(u64, u64)>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(image) = next_member(&recovery.preserve_taint, after) else {
            recovery.phase = ScopedRecoveryPhase::PreserveDoom { after: None };
            return true;
        };
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::PreserveTaint { after };
            return false;
        };
        journal.taint_unclaimed_image(image, paid);
        after = Some(image);
    }
}

fn preserve_doom(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        if !drive_retirement(journal, model, recovery, credit) || credit.left() == 0 {
            recovery.phase = ScopedRecoveryPhase::PreserveDoom { after };
            return false;
        }
        let Some(key) = next_member(&recovery.preserve_doomed, after) else {
            recovery.phase = ScopedRecoveryPhase::OverflowDrain;
            return true;
        };
        let paid = credit.pay().expect("credit left");
        after = Some(key);
        if recovery.doomed_done.insert(key) {
            let capable = recovery.preserve_doomed_capable.contains(&key);
            recovery.model_retire = journal.doom_abandoned_key(key, recovery.upper, capable, paid);
        } else {
            drop(paid);
        }
    }
}

fn overflow_drain(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    credit: &mut Credit<'_>,
) -> bool {
    while journal.overflow_owed() {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::OverflowDrain;
            return false;
        };
        journal.overflow_step(paid);
    }
    recovery.phase = if !recovery.preserve_taint.is_empty() {
        ScopedRecoveryPhase::TaintDrainOpen { after: None }
    } else if recovery.stream {
        ScopedRecoveryPhase::FenceAll { after: None }
    } else {
        ScopedRecoveryPhase::Fence { after: None }
    };
    true
}

/// The first member of an ordered cursor-owned set past `after` (cursor
/// memory, not a journal leaf).
fn next_member<T: Ord + Copy>(set: &BTreeSet<T>, after: Option<T>) -> Option<T> {
    match after {
        None => set.iter().next().copied(),
        Some(last) => set
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next()
            .copied(),
    }
}

/// Sorted unique insertion into the failure scope (prepaid at the key
/// count by the audit preflight).
fn sorted_insert(scope: &mut Vec<ObjectDomain>, domain: ObjectDomain) {
    if let Err(at) = scope.binary_search(&domain) {
        scope.insert(at, domain);
    }
}

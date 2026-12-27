//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/recovery_cursor.rs

use super::*;
use crate::semantics_objects::journal::{KeysRead, RecoveryMode};

pub(super) fn lost_keys(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<KeysRead>,
    credit: &mut Credit<'_>,
) -> bool {
    while let Some(process) = recovery.lost_calls.first().copied() {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::LostKeys { after };
            return false;
        };
        after = match journal.key_of_process(process, after, paid) {
            Some((key, read)) => {
                recovery.scope.domains.insert(key);
                recovery.scope.images.insert(read.0);
                Some(read)
            }
            None => {
                recovery.lost_calls.remove(&process);
                None
            }
        };
    }
    recovery.phase = ScopedRecoveryPhase::ClassifyOpen { after: None };
    true
}

pub(super) fn taint_drain_open(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::TaintDrainOpen { after };
            return false;
        };
        match journal.taint_drain_open(after, &recovery.preserve_taint, paid) {
            Some(native) => after = Some(native),
            None => {
                recovery.phase = ScopedRecoveryPhase::TaintDrainRefused { read: 0, write: 0 };
                return true;
            }
        }
    }
}

pub(super) fn taint_drain_refused(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut read: usize,
    mut write: usize,
    credit: &mut Credit<'_>,
) -> bool {
    while read < journal.refused_len() {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::TaintDrainRefused { read, write };
            return false;
        };
        journal.compact_refused(
            read,
            &mut write,
            RefusedDrop::Images(&recovery.preserve_taint),
            paid,
        );
        read += 1;
    }
    journal.truncate_refused(write);
    recovery.phase = if recovery.stream {
        ScopedRecoveryPhase::FenceAll { after: None }
    } else {
        ScopedRecoveryPhase::Fence { after: None }
    };
    true
}

pub(super) fn fence(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        if !drive_retirement(journal, model, recovery, credit) || credit.left() == 0 {
            recovery.phase = ScopedRecoveryPhase::Fence { after };
            return false;
        }
        let Some(key) = next_member_after(&recovery.scope.domains, after) else {
            recovery.phase = ScopedRecoveryPhase::WipeOpen { after: None };
            return true;
        };
        let paid = credit.pay().expect("credit left");
        after = Some(key);
        let retirement = if recovery.mode == RecoveryMode::LostCalls {
            let visit = journal.fence_lost_key(key, recovery.mode, recovery.upper, paid);
            if visit.count_unregistered {
                model.count_unregistered_loss();
            }
            visit.retire
        } else {
            journal.fence_scoped_key(key, recovery.upper, paid)
        };
        if retirement.is_some() {
            recovery.model_retire = retirement;
        }
    }
}

pub(super) fn fence_all(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        if !drive_retirement(journal, model, recovery, credit) || credit.left() == 0 {
            recovery.phase = ScopedRecoveryPhase::FenceAll { after };
            return false;
        }
        let paid = credit.pay().expect("credit left");
        let Some(visit) = journal.fence_all_key(after, recovery.mode, recovery.upper, paid) else {
            recovery.phase = ScopedRecoveryPhase::WipeOpen { after: None };
            return true;
        };
        after = Some(visit.key);
        if visit.count_unregistered {
            // Unregistered pending keys never sealed, so the fence
            // records no model gap for them: an H3 loss counts one named
            // loss per such key, degrading per key.
            model.count_unregistered_loss();
        }
        recovery.stream_scope.push(visit.scope);
        if let Some(retirement) = visit.retire {
            recovery.model_retire = Some(retirement);
        }
    }
}

pub(super) fn wipe_open(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(native) = next_member_after(&recovery.wiped_open, after) else {
            recovery.phase = ScopedRecoveryPhase::WipeRefused { read: 0, write: 0 };
            return true;
        };
        if let Some(excused) = recovery.verdict.take() {
            let Some(paid) = credit.pay() else {
                recovery.verdict = Some(excused);
                recovery.phase = ScopedRecoveryPhase::WipeOpen { after };
                return false;
            };
            journal.wipe_open_decided(native, excused, paid);
            after = Some(native);
            continue;
        }
        let checked = match recovery.check.take() {
            Some(read) => read,
            None => {
                let Some(paid) = credit.pay() else {
                    recovery.phase = ScopedRecoveryPhase::WipeOpen { after };
                    return false;
                };
                match journal.wipe_open(native, paid) {
                    WipeOpen::Done => {
                        after = Some(native);
                        continue;
                    }
                    WipeOpen::Check { shape, function } => {
                        CheckedRead::preserve(native, shape, function, (0, 0), false)
                    }
                }
            }
        };
        // An undecidable excuse leaves the late terminal to taint at
        // ingest (fail closed).
        recovery.verdict = Some(
            match journal.claim_probe(&checked.shape, None, &mut recovery.deposit, credit) {
                ClaimProbe::Fits(paid) => {
                    journal.queued_returns_neutral(&checked.shape, checked.function, paid)
                }
                ClaimProbe::Never => false,
                ClaimProbe::Yield => {
                    recovery.check = Some(checked);
                    recovery.phase = ScopedRecoveryPhase::WipeOpen { after };
                    return false;
                }
            },
        );
    }
}

pub(super) fn wipe_refused(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut read: usize,
    mut write: usize,
    credit: &mut Credit<'_>,
) -> bool {
    while read < journal.refused_len() {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::WipeRefused { read, write };
            return false;
        };
        journal.compact_refused(
            read,
            &mut write,
            RefusedDrop::Identities(&recovery.wiped_refused),
            paid,
        );
        read += 1;
    }
    journal.truncate_refused(write);
    // A stream recovery additionally drops every claim and the retained
    // census itself, like the synchronous staged void it replaces.
    if recovery.stream {
        journal.clear_claims_and_census();
    }
    recovery.phase = if recovery.mode == RecoveryMode::LostCalls {
        // The process goes on under the same keys: its old claims would never
        // be used and never go.
        ScopedRecoveryPhase::RawClaims {
            after: None,
            current: None,
        }
    } else {
        ScopedRecoveryPhase::Done
    };
    true
}

pub(super) fn stop_open(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::StopOpen { after };
            return false;
        };
        let Some((native, converted)) = journal.open_converted_for(after, paid) else {
            recovery.phase = ScopedRecoveryPhase::StopRefused { index: 0 };
            return true;
        };
        if let Some(key) = converted {
            recovery.stop_tracked.insert(key);
        }
        after = Some(native);
    }
}

pub(super) fn stop_refused(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut index: usize,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::StopRefused { index };
            return false;
        };
        let Some((image, _)) = journal.refused_at(index, paid) else {
            recovery.phase = ScopedRecoveryPhase::StopKeys {
                after: None,
                visiting: None,
            };
            return true;
        };
        recovery.stop_refused.entry(image).or_default().push(index);
        index += 1;
    }
}

/// Stop: decide and refuse keys in key order. A key is tracked when an
/// open entry converted for it, or when one of its image's refused begins
/// attributes to it against the live set as it stands at that key.
pub(super) fn stop_keys(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    mut visiting: Option<StopVisit>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        if !drive_retirement(journal, model, recovery, credit) || credit.left() == 0 {
            recovery.phase = ScopedRecoveryPhase::StopKeys { after, visiting };
            return false;
        }
        let mut visit = match visiting {
            Some(visit) => visit,
            None => {
                let paid = credit.pay().expect("credit left");
                let Some((key, _)) = journal.key_after(after, paid) else {
                    recovery.phase = ScopedRecoveryPhase::StopClear;
                    return true;
                };
                StopVisit {
                    key,
                    at: 0,
                    tracked: recovery.stop_tracked.contains(&key),
                }
            }
        };
        let image = visit.key.image();
        let members = recovery.stop_refused.get(&image).map_or(0, Vec::len);
        while !visit.tracked && visit.at < members {
            let shape = match recovery.check.take() {
                Some(read) => read.shape,
                None => {
                    let Some(paid) = credit.pay() else {
                        recovery.phase = ScopedRecoveryPhase::StopKeys {
                            after,
                            visiting: Some(visit),
                        };
                        return false;
                    };
                    let index = recovery.stop_refused[&image][visit.at];
                    match journal.refused_at(index, paid) {
                        Some((_, shape)) => shape,
                        None => {
                            visit.at += 1;
                            continue;
                        }
                    }
                }
            };
            // An attribution too large to decide tracks the key (fail
            // closed: the key refuses).
            match journal.claim_probe(&shape, Some(image), &mut recovery.deposit, credit) {
                ClaimProbe::Fits(paid) => {
                    if journal.attributes_to(visit.key, &shape, None, paid) {
                        visit.tracked = true;
                    } else {
                        visit.at += 1;
                    }
                }
                ClaimProbe::Never => visit.tracked = true,
                ClaimProbe::Yield => {
                    recovery.check = Some(CheckedRead::refused_shape(shape));
                    recovery.phase = ScopedRecoveryPhase::StopKeys {
                        after,
                        visiting: Some(visit),
                    };
                    return false;
                }
            }
        }
        if visit.tracked {
            let Some(paid) = credit.pay() else {
                visit.at = members;
                recovery.phase = ScopedRecoveryPhase::StopKeys {
                    after,
                    visiting: Some(visit),
                };
                return false;
            };
            recovery.model_retire = Some(journal.stop_refuse_key(visit.key, paid));
        }
        after = Some(visit.key);
        visiting = None;
    }
}

pub(super) fn stop_clear(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    credit: &mut Credit<'_>,
) -> bool {
    let Some(paid) = credit.pay() else {
        recovery.phase = ScopedRecoveryPhase::StopClear;
        return false;
    };
    journal.stop_clear(paid);
    recovery.phase = if recovery.collect_scope {
        ScopedRecoveryPhase::ScopeAll { after: None }
    } else {
        ScopedRecoveryPhase::Done
    };
    true
}

pub(super) fn scope_all(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::ScopeAll { after };
            return false;
        };
        let Some((key, domain)) = journal.key_after(after, paid) else {
            recovery.phase = ScopedRecoveryPhase::Done;
            return true;
        };
        recovery.stream_scope.push(domain);
        after = Some(key);
    }
}

/// Seal-time doom: drop the doomed key's image's staged opens that
/// converted for it or attribute to it against the live set frozen at
/// the decision.
pub(super) fn doom_open(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    let key = recovery.doom_key.expect("doom rejection");
    loop {
        if let Some(drop) = recovery.verdict.take() {
            let native = recovery.verdict_at.take().expect("decided open");
            if drop {
                let Some(paid) = credit.pay() else {
                    recovery.verdict = Some(drop);
                    recovery.verdict_at = Some(native);
                    recovery.phase = ScopedRecoveryPhase::DoomOpen { after };
                    return false;
                };
                journal.drop_open_decided(native, paid);
            }
            after = Some(native);
            continue;
        }
        let checked = match recovery.check.take() {
            Some(read) => read,
            None => {
                let Some(paid) = credit.pay() else {
                    recovery.phase = ScopedRecoveryPhase::DoomOpen { after };
                    return false;
                };
                match journal.doom_open(after, key, paid) {
                    None => {
                        recovery.phase = ScopedRecoveryPhase::DoomRefused { read: 0, write: 0 };
                        return true;
                    }
                    Some((native, DoomOpen::Skip | DoomOpen::Dropped)) => {
                        after = Some(native);
                        continue;
                    }
                    Some((native, DoomOpen::Check(shape))) => CheckedRead::open(native, shape),
                }
            }
        };
        let native = checked.native.expect("checked open");
        // The frozen live set is indexed, so only the identity's own
        // claims price the decision. A row drops only when the paid
        // attribution proves it the doomed key's; one whose claims are
        // too many to decide stays staged (a sibling's history is never
        // dropped on uncertainty; the doom's own scope is unchanged).
        let drop = match journal.claim_probe(&checked.shape, None, &mut recovery.deposit, credit) {
            ClaimProbe::Fits(paid) => {
                journal.attributes_to(key, &checked.shape, Some(&recovery.doom_live), paid)
            }
            ClaimProbe::Never => false,
            ClaimProbe::Yield => {
                recovery.check = Some(checked);
                recovery.phase = ScopedRecoveryPhase::DoomOpen { after };
                return false;
            }
        };
        recovery.verdict = Some(drop);
        recovery.verdict_at = Some(native);
    }
}

pub(super) fn doom_refused(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut read: usize,
    mut write: usize,
    credit: &mut Credit<'_>,
) -> bool {
    let key = recovery.doom_key.expect("doom rejection");
    while read < journal.refused_len() {
        if let Some(drop) = recovery.verdict.take() {
            let Some(paid) = credit.pay() else {
                recovery.verdict = Some(drop);
                recovery.phase = ScopedRecoveryPhase::DoomRefused { read, write };
                return false;
            };
            journal.compact_refused(read, &mut write, RefusedDrop::This(drop), paid);
            read += 1;
            continue;
        }
        let shape = match recovery.check.take() {
            Some(checked) => checked.shape,
            None => {
                let Some(paid) = credit.pay() else {
                    recovery.phase = ScopedRecoveryPhase::DoomRefused { read, write };
                    return false;
                };
                match journal.doom_refused_visit(read, &mut write, key, paid) {
                    Some(shape) => shape,
                    None => {
                        read += 1;
                        continue;
                    }
                }
            }
        };
        recovery.verdict = Some(
            match journal.claim_probe(&shape, None, &mut recovery.deposit, credit) {
                ClaimProbe::Fits(paid) => {
                    journal.attributes_to(key, &shape, Some(&recovery.doom_live), paid)
                }
                // Undecidable: kept, as for the staged originals above.
                ClaimProbe::Never => false,
                ClaimProbe::Yield => {
                    recovery.check = Some(CheckedRead::refused_shape(shape));
                    recovery.phase = ScopedRecoveryPhase::DoomRefused { read, write };
                    return false;
                }
            },
        );
    }
    journal.truncate_refused(write);
    recovery.phase = ScopedRecoveryPhase::Retire;
    true
}

pub(super) fn raw_keys(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        if !drive_retirement(journal, model, recovery, credit) || credit.left() == 0 {
            recovery.phase = ScopedRecoveryPhase::RawKeys { after };
            return false;
        }
        let paid = credit.pay().expect("credit left");
        let Some((key, scope, retirement)) = journal.raw_key(after, paid) else {
            recovery.phase = ScopedRecoveryPhase::RawOpen { after: None };
            return true;
        };
        after = Some(key);
        if let Some(domain) = scope {
            recovery.stream_scope.push(domain);
        }
        if let Some(retirement) = retirement {
            recovery.model_retire = Some(retirement);
        }
    }
}

pub(super) fn raw_open(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::RawOpen { after };
            return false;
        };
        match journal.raw_open(after, paid) {
            Some(native) => after = Some(native),
            None => {
                recovery.phase = ScopedRecoveryPhase::RawRefused { read: 0, write: 0 };
                return true;
            }
        }
    }
}

pub(super) fn raw_refused(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut read: usize,
    mut write: usize,
    credit: &mut Credit<'_>,
) -> bool {
    while read < journal.refused_len() {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::RawRefused { read, write };
            return false;
        };
        journal.compact_refused(read, &mut write, RefusedDrop::Tainted, paid);
        read += 1;
    }
    journal.truncate_refused(write);
    recovery.phase = ScopedRecoveryPhase::RawClaims {
        after: None,
        current: None,
    };
    true
}

pub(super) fn raw_claims(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<CallIdentity>,
    mut current: Option<CallIdentity>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let ended = &recovery.scope.images;
        match journal.raw_claims_step(after, current, ended, credit) {
            ClaimsStep::Done => {
                recovery.phase = ScopedRecoveryPhase::Retire;
                return true;
            }
            ClaimsStep::Visited(identity) => {
                after = Some(identity);
                current = None;
            }
            ClaimsStep::Enter(identity) => current = Some(identity),
            ClaimsStep::Removed => {}
            ClaimsStep::Yield => {
                recovery.phase = ScopedRecoveryPhase::RawClaims { after, current };
                return false;
            }
        }
    }
}

pub(super) fn s1_subjects(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::S1Subjects { after };
            return false;
        };
        let Some((native, subject)) = journal.s1_subject(after, paid) else {
            recovery.phase = ScopedRecoveryPhase::S1Tainted { after: None };
            return true;
        };
        after = Some(native);
        match subject {
            S1Subject::None => {}
            S1Subject::Domain(domain) => sorted_insert(&mut recovery.stream_scope, domain),
            S1Subject::Fallback => recovery.image_fallback = true,
        }
    }
}

pub(super) fn s1_tainted(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let Some(paid) = credit.pay() else {
            recovery.phase = ScopedRecoveryPhase::S1Tainted { after };
            return false;
        };
        let Some((key, domain)) = journal.tainted_key_domain(after, paid) else {
            recovery.phase = ScopedRecoveryPhase::S1Refuse { after: None };
            return true;
        };
        after = Some(key);
        if let Some(domain) = domain {
            // Independent image/overflow evidence keeps its full union.
            recovery.image_fallback = true;
            sorted_insert(&mut recovery.stream_scope, domain);
        }
    }
}

pub(super) fn s1_refuse(
    journal: &mut JournalLeaves<'_>,
    model: &mut ModelLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalDomainKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        if !drive_retirement(journal, model, recovery, credit) || credit.left() == 0 {
            recovery.phase = ScopedRecoveryPhase::S1Refuse { after };
            return false;
        }
        let paid = credit.pay().expect("credit left");
        let Some((key, retirement)) = journal.s1_refuse_key(after, &recovery.stream_scope, paid)
        else {
            recovery.phase = ScopedRecoveryPhase::S1Dispose { after: None };
            return true;
        };
        after = Some(key);
        if let Some(retirement) = retirement {
            recovery.model_retire = Some(retirement);
        }
    }
}

pub(super) fn s1_dispose(
    journal: &mut JournalLeaves<'_>,
    recovery: &mut ScopedRecovery,
    mut after: Option<JournalNativeKey>,
    credit: &mut Credit<'_>,
) -> bool {
    loop {
        let checked = match recovery.check.take() {
            Some(read) => read,
            None => {
                let Some(paid) = credit.pay() else {
                    recovery.phase = ScopedRecoveryPhase::S1Dispose { after };
                    return false;
                };
                match journal.s1_dispose_read(after, paid) {
                    None => {
                        recovery.phase = ScopedRecoveryPhase::Retire;
                        return true;
                    }
                    Some((native, None)) => {
                        after = Some(native);
                        continue;
                    }
                    Some((native, Some(shape))) => CheckedRead::open(native, shape),
                }
            }
        };
        let native = checked.native.expect("checked subject");
        // A decided "never fits" persists (`verdict`), so the disposal's
        // own unit is owed, not the probe again.
        let paid = if recovery.verdict.is_some() {
            let unit = credit.pay().map(S1DisposePaid::Plain);
            if unit.is_some() {
                recovery.verdict = None;
            }
            unit
        } else {
            match journal.claim_probe(&checked.shape, None, &mut recovery.deposit, credit) {
                ClaimProbe::Fits(paid) => Some(S1DisposePaid::Claims(paid)),
                // The own-claim check can never fit one credit: the
                // original still disposes for one unit, leaving its claim
                // (its key is refused, so the claim can never convert).
                ClaimProbe::Never => match credit.pay() {
                    Some(unit) => Some(S1DisposePaid::Plain(unit)),
                    None => {
                        recovery.verdict = Some(false);
                        None
                    }
                },
                ClaimProbe::Yield => None,
            }
        };
        let Some(paid) = paid else {
            recovery.check = Some(checked);
            recovery.phase = ScopedRecoveryPhase::S1Dispose { after };
            return false;
        };
        journal.s1_dispose(native, paid);
        after = Some(native);
    }
}

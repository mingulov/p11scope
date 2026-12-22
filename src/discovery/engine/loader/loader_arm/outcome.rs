//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

/// Which arm-deferral cause denied the binding: the two agree on the
/// retry (re-arm next tick, no record) but count separately on the
/// attribution ledger, so the throughput loss each represents is
/// measured per cause instead of inferred from bound-context deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArmDeferralSite {
    /// The loader pins waited for the handle budget: the view re-arms
    /// next tick instead of binding partial.
    PinsWait,
    /// The loader apply was refused by the silent proven-exit abort
    /// (usually a stale dead sibling in the shared candidate) or
    /// additions already closed, while the view stayed valid.
    ApplyDenied,
}

/// The attribution pair for one deferral site: the arm path's subject
/// with the site's finite reason. Noted, never filed, so the pair
/// counts on the attribution ledger (which lists it as not published)
/// without reaching the capture document.
pub(in crate::discovery::engine) fn deferred_arm_attribution(site: ArmDeferralSite) -> Skipped {
    let reason = match site {
        ArmDeferralSite::PinsWait => {
            "the loader arm deferred while its pins waited for the handle budget"
        }
        ArmDeferralSite::ApplyDenied => "the loader arm deferred on a silently denied apply",
    };
    Skipped {
        subject: "live loader arming".into(),
        reason: reason.into(),
    }
}

/// The funnel notes to the passed ledger: production passes the
/// process-global one, and a test may pass an owned instance no
/// parallel sibling files beside.
pub(in crate::discovery::engine) fn loader_arm_outcome(
    generation_valid: bool,
    result: std::result::Result<bool, LoaderArmFailure>,
    ledger: &std::sync::Mutex<attribution::Ledger>,
) -> LoaderArmOutcome {
    // Every deferral counts once at this single funnel, however the
    // generation resolves below: a lost generation keeps the deferral
    // failure, and the binding it never attempted is still throughput
    // lost to this cause.
    if let Err(LoaderArmFailure::Deferred { site, .. }) = &result {
        attribution::note_to(ledger, &deferred_arm_attribution(*site));
    }
    if !generation_valid {
        let changed = match &result {
            Ok(changed) => *changed,
            Err(LoaderArmFailure::Deferred { changed, .. }) => *changed,
            Err(_) => false,
        };
        return LoaderArmOutcome::GenerationLost {
            changed,
            failure: result.err(),
        };
    }
    match result {
        Ok(changed) => LoaderArmOutcome::Changed(changed),
        Err(LoaderArmFailure::Ordinary(error)) => LoaderArmOutcome::OrdinaryFailure(error),
        Err(LoaderArmFailure::Invariant(error)) => LoaderArmOutcome::Invariant(error),
        Err(LoaderArmFailure::NotArmable) => LoaderArmOutcome::NotArmable,
        Err(LoaderArmFailure::Deferred { changed, site }) => {
            LoaderArmOutcome::Deferred { changed, site }
        }
    }
}

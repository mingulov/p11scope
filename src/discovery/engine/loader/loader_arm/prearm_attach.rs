//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

#[derive(Debug)]
pub(in crate::discovery::engine) enum OwnedPrearmAttachDisposition {
    Attached,
    Unavailable {
        /// For the report.
        told: &'static str,
        reason: String,
    },
    Lifecycle {
        producer_exists: bool,
        reason: String,
    },
}

pub(in crate::discovery::engine) fn classify_owned_prearm_attach(
    attach: GenerationMutation<std::result::Result<bool, DynamicLoaderAttachFailure>>,
) -> OwnedPrearmAttachDisposition {
    match attach {
        GenerationMutation::Committed(Ok(true)) => OwnedPrearmAttachDisposition::Attached,
        GenerationMutation::Committed(Err(
            error @ DynamicLoaderAttachFailure::KernelUnavailable(_),
        )) => OwnedPrearmAttachDisposition::Unavailable {
            told: error.unset_reason(),
            reason: error.to_string(),
        },
        GenerationMutation::Committed(Err(error)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: false,
            reason: format!(
                "{}: dynamic loader attachment invariant failed: {error}",
                crate::report_reasons::LOADER_HOOK_UNSET_REASON
            ),
        },
        GenerationMutation::PrecheckFailed => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: false,
            reason: "the owned executable provenance changed before loader attachment".into(),
        },
        GenerationMutation::PostcheckFailed(Err(error)) => {
            OwnedPrearmAttachDisposition::Lifecycle {
                producer_exists: false,
                reason: format!(
                    "the owned executable provenance changed around failed loader attachment: {error}"
                ),
            }
        }
        GenerationMutation::Committed(Ok(false)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: true,
            reason: "the pre-arm loader context unexpectedly reused an existing producer".into(),
        },
        GenerationMutation::PostcheckFailed(Ok(_)) => OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: true,
            reason: "the owned executable provenance changed around loader attachment".into(),
        },
    }
}

#[derive(Debug)]
pub(in crate::discovery::engine) enum LoaderArmFailure {
    Ordinary(anyhow::Error),
    Invariant(anyhow::Error),
    /// The view was never an arming candidate: no executable (exe readlink
    /// ENOENT) or a static executable (locator None). Silent `Ok(false)`,
    /// no mark, no loader-registry record — retried next tick like any
    /// unarmed view.
    NotArmable,
    /// Binding was never attempted. Silent re-arm next tick, no record —
    /// the apply committed nothing and disclosed nothing, so no context
    /// exists to classify. Carries the apply's `changed` resync signal
    /// and the deferral site, which the attribution ledger counts.
    Deferred {
        changed: bool,
        site: ArmDeferralSite,
    },
}

impl LoaderArmFailure {
    pub(in crate::discovery::engine) fn ordinary(error: anyhow::Error) -> Self {
        Self::Ordinary(error)
    }

    pub(in crate::discovery::engine) fn invariant(error: anyhow::Error) -> Self {
        Self::Invariant(error)
    }
}

impl From<anyhow::Error> for LoaderArmFailure {
    fn from(error: anyhow::Error) -> Self {
        Self::ordinary(error)
    }
}

pub(in crate::discovery::engine) fn begin_owned_prearm_retirement_with<T>(
    registry: &mut LoaderRegistry,
    context: LoaderContextId,
    registry_attached: bool,
    errors: &mut Vec<String>,
    drain: impl FnOnce() -> Result<T>,
) -> Option<T> {
    let transition = if registry_attached {
        registry.tombstone(context)
    } else {
        registry.cancel_prepared(context)
    };
    if let Err(error) = transition {
        errors.push(error);
    }
    match drain() {
        Ok(drained) => Some(drained),
        Err(error) => {
            errors.push(format!("post-detach discovery drain failed: {error:#}"));
            None
        }
    }
}

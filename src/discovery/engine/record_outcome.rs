//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) fn begin_discovery_batch(
    records: Vec<QueuedDiscoveryRecord>,
    predispatch: Result<()>,
) -> BatchStart {
    match predispatch {
        Ok(()) => Ok(records),
        Err(error) => Err((error, records)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordRejection {
    ExportNoRetainedView,
    ExportNoLowerableOwner,
    SelectionUnattributed,
    LoaderMissingCounterAuthority,
    LoaderInvalidContext,
    LoaderNoRetainedView,
    LoaderUnknownContext,
    LoaderMissingMapping,
    LoaderMismatchedMapping,
    LoaderPinnedIdentityMismatch,
    LoaderValidationFailure,
    UnknownKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiscoveryRecordOutcome {
    Applied {
        changed: bool,
        required_complete: bool,
    },
    Rejected(RecordRejection),
    TerminalSelectionHandoff {
        view: ProcessViewId,
        owner: LoaderContextId,
    },
    /// A live publication that waited for library handles: nothing was
    /// applied, and the record pass restores the untouched record plus
    /// the unprocessed rest at the head of the pending FIFO.
    HandlesDeferred,
    /// A validated loader scan that waited for library handles:
    /// nothing was committed, and the caller re-parks only its own
    /// context (a catch-up service re-queues the key; a record handler
    /// re-inserts its resolving stamps or restores its record).
    LoaderScanDeferred,
    /// The look after an arm was cut short from outside, by the capture's
    /// stop, a used-up allowance or an attach that was put off or refused. It
    /// is still owed.
    LoaderScanCut {
        /// Hooks were taken off meanwhile, so the plan is another one.
        changed: bool,
    },
}

impl DiscoveryRecordOutcome {
    pub(super) fn applied(changed: bool, required_complete: bool) -> Self {
        Self::Applied {
            changed,
            required_complete,
        }
    }

    pub(super) fn changed(self) -> bool {
        match self {
            Self::Applied { changed, .. } | Self::LoaderScanCut { changed } => changed,
            Self::Rejected(_)
            | Self::TerminalSelectionHandoff { .. }
            | Self::HandlesDeferred
            | Self::LoaderScanDeferred => false,
        }
    }

    pub(super) fn required_complete(self) -> bool {
        matches!(
            self,
            Self::Applied {
                required_complete: true,
                ..
            } | Self::TerminalSelectionHandoff { .. }
        )
    }
}

pub(super) struct PauseClosure {
    pub(super) required_complete: bool,
}

/// Why a no-unique-loader-context row was filed for one view (typed so
/// capture-end settlement never confuses the transient arm-not-landed
/// race, which a later unique attach resolves, with an ambiguity,
/// which never settles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoaderContextGapCause {
    /// No attached context existed and no deferred re-arm was owed: the
    /// arm had simply not landed when the attach ran.
    MissingContext,
    /// Two or more attached contexts: attribution is impossible, never
    /// retried, and never settled by a later collapse.
    Ambiguous,
}

/// Which attach filed the row. Each subject's row withdraws
/// independently: a settled export row leaves an unsettled getter row
/// (and vice versa) standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum LoaderContextGapSubject {
    Export,
    ManifestGetter,
}

impl PauseClosure {
    pub(super) fn new(additions_allowed: bool) -> Self {
        Self {
            required_complete: additions_allowed,
        }
    }

    pub(super) fn observe_apply(&mut self, outcome: &ApplyOutcome) {
        self.required_complete &= outcome.required_complete();
    }

    pub(super) fn fail(&mut self) {
        self.required_complete = false;
    }

    pub(super) fn required_complete(&self) -> bool {
        self.required_complete
    }
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed observer-fatal errors: the only error type the capture loop exit
//! accepts (lane v072-capture-handback fix2, owner rule 22:15). A fatal names
//! the observer-wide site that raised it (BPF load/attach, ring setup, output
//! write, or an internal invariant breach); per-process failures travel as
//! typed gaps (`crate::discovery::loader_outcome`), never as this type.
//! The reasons are the closed list [`FatalSite`]; a new one is added there
//! and in `typed_per_process_boundary_is_mechanical`. There is deliberately no
//! `From<anyhow::Error>` (and no `From<LoaderStepError>`) so a bare `?`
//! cannot silently promote an unclassified error into a fatal.

use std::fmt;

/// Every reason to end a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FatalSite {
    ClassifyLoaderStepError,
    ProcessValidatedLoaderScan,
    ProcessSelectionLowering,
    LoaderArmScanAuthority,
    DiscoveryPass,
    EndDecision,
    DrainEvents,
    Snapshot,
    PinCheck,
    Stdout,
    DrainRounds,
    TraceOutput,
    TraceTick,
    TraceLoss,
    OpenStdout,
    CreateTraceOutput,
    LoadMechShapes,
    EmitTraceHeader,
    #[cfg(test)]
    Test,
}

impl FatalSite {
    fn label(self) -> &'static str {
        match self {
            Self::ClassifyLoaderStepError => "classify_loader_step_error",
            Self::ProcessValidatedLoaderScan => "process_validated_loader_scan",
            Self::ProcessSelectionLowering => "process_selection_lowering",
            Self::LoaderArmScanAuthority => "loader_arm_scan_authority",
            Self::DiscoveryPass => "loop:discovery-pass",
            Self::EndDecision => "loop:end-decision",
            Self::DrainEvents => "loop:drain-events",
            Self::Snapshot => "loop:snapshot",
            Self::PinCheck => "loop:pin-check",
            Self::Stdout => "loop:stdout",
            Self::DrainRounds => "loop:drain-rounds",
            Self::TraceOutput => "loop:trace-output",
            Self::TraceTick => "loop:trace-tick",
            Self::TraceLoss => "loop:trace-loss",
            Self::OpenStdout => "run:open-stdout",
            Self::CreateTraceOutput => "run:create-trace-output",
            Self::LoadMechShapes => "run:load-mech-shapes",
            Self::EmitTraceHeader => "run:emit-trace-header",
            #[cfg(test)]
            Self::Test => "test",
        }
    }
}

/// An observer-wide failure that must end the capture. Every other failure
/// inside per-process work degrades to a counted gap instead.
#[derive(Debug)]
pub(crate) struct ObserverFatal {
    site: FatalSite,
    error: anyhow::Error,
}

impl ObserverFatal {
    /// Raise an observer-wide failure observed at `site` (BPF load/attach of
    /// the observer, ring setup, output write).
    pub(crate) fn new(site: FatalSite, error: anyhow::Error) -> Self {
        Self { site, error }
    }

    /// Raise an internal invariant breach observed at `site`. `detail` carries the failed check / original message
    /// for triage; it never invents per-process facts.
    pub(crate) fn internal(site: FatalSite, detail: String) -> Self {
        Self {
            site,
            error: anyhow::anyhow!("internal invariant breach: {detail}"),
        }
    }

    /// Unwrap for the CLI boundary (`run_owned` exit mapping). The only
    /// `ObserverFatal` -> `anyhow::Error` conversion in the tree; per-process
    /// paths can never produce this type, so nothing is mislabelled here.
    pub(crate) fn into_inner(self) -> anyhow::Error {
        // The site label survives unwrapping (hy4f F1 / Devin #3): the
        // settlement boundary reports WHERE the fatal was raised, not just
        // its cause chain.
        self.error
            .context(format!("observer-fatal[{}]", self.site.label()))
    }

    /// Lift a batch-channel error at a loop site: a typed fatal
    /// rides through unchanged; anything else becomes a fatal at `site`.
    /// Batch functions stay anyhow so terminal `DeferredDiscoveryItem`
    /// control flow is untouched; this is the only anyhow -> fatal edge.
    /// Callers must not `.context(...)` typed fatals
    /// before this: only the outermost error downcasts.
    pub(crate) fn lift_loop_error(site: FatalSite, error: anyhow::Error) -> Self {
        match error.downcast::<ObserverFatal>() {
            Ok(fatal) => fatal,
            Err(error) => Self::new(site, error),
        }
    }

    /// Test-only fatal at the fixed `test` site. `#[cfg(test)]`-gated so the
    /// compiler rejects any production use.
    #[cfg(test)]
    pub(crate) fn for_test(detail: String) -> Self {
        Self::internal(FatalSite::Test, detail)
    }

    /// Test-only lift: a typed fatal rides through, anything else becomes a
    /// fatal at the fixed `test` site. For test wrappers around converted
    /// production calls.
    #[cfg(test)]
    pub(crate) fn lift_test(error: anyhow::Error) -> Self {
        match error.downcast::<ObserverFatal>() {
            Ok(fatal) => fatal,
            Err(error) => Self::new(FatalSite::Test, error),
        }
    }
}

impl fmt::Display for ObserverFatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let site = self.site.label();
        write!(f, "observer-fatal[{site}]: {:#}", self.error)
    }
}

impl std::error::Error for ObserverFatal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names_site_and_chain() {
        let fatal = ObserverFatal::new(
            FatalSite::Stdout,
            anyhow::anyhow!("broken pipe").context("flushing"),
        );
        let text = format!("{fatal}");
        assert!(text.starts_with("observer-fatal[loop:stdout]:"), "{text}");
        assert!(text.contains("broken pipe"), "{text}");
    }

    #[test]
    fn internal_marks_invariant_breach() {
        let fatal = ObserverFatal::internal(FatalSite::ClassifyLoaderStepError, "x".to_string());
        assert!(
            format!("{fatal}").contains("internal invariant breach"),
            "{fatal}"
        );
    }

    #[test]
    fn lift_preserves_typed_fatal_verbatim() {
        let fatal = ObserverFatal::new(FatalSite::Stdout, anyhow::anyhow!("eof"));
        let lifted =
            ObserverFatal::lift_loop_error(FatalSite::DrainRounds, anyhow::Error::from(fatal));
        // The original site survives: the lift never re-tags a typed fatal.
        assert_eq!(format!("{lifted}"), "observer-fatal[loop:stdout]: eof");
    }

    #[test]
    fn lift_tags_untyped_errors_at_site() {
        let lifted =
            ObserverFatal::lift_loop_error(FatalSite::DrainRounds, anyhow::anyhow!("ring torn"));
        assert_eq!(
            format!("{lifted}"),
            "observer-fatal[loop:drain-rounds]: ring torn"
        );
    }

    #[test]
    fn into_inner_returns_the_chain() {
        let fatal = ObserverFatal::for_test("boom".to_string());
        let error = fatal.into_inner();
        assert!(format!("{error:#}").contains("boom"), "{error:#}");
    }

    #[test]
    fn into_inner_keeps_the_site_label() {
        let fatal = ObserverFatal::new(FatalSite::Stdout, anyhow::anyhow!("eof"));
        let error = fatal.into_inner();
        let text = format!("{error:#}");
        assert!(text.contains("observer-fatal[loop:stdout]"), "{text}");
        assert!(text.contains("eof"), "{text}");
    }
}

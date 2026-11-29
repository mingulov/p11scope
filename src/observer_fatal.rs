//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed observer-fatal errors: the only error type the capture loop exit
//! accepts (lane v072-capture-handback fix2, owner rule 22:15). A fatal names
//! the observer-wide site that raised it (BPF load/attach, ring setup, output
//! write, or an internal invariant breach); per-process failures travel as
//! typed gaps (`crate::discovery::loader_outcome`), never as this type.
//! Construction is allowlisted: the mechanical test
//! `observer_fatal_constructor_allowlist` fails on any `ObserverFatal::`
//! occurrence outside the listed sites. There is deliberately no
//! `From<anyhow::Error>` (and no `From<LoaderStepError>`) so a bare `?`
//! cannot silently promote an unclassified error into a fatal.

use std::fmt;

/// An observer-wide failure that must end the capture. Construct only at
/// allowlisted sites (see the mechanical test); every other failure inside
/// per-process work degrades to a counted gap instead.
#[derive(Debug)]
pub(crate) struct ObserverFatal {
    site: &'static str,
    error: anyhow::Error,
}

impl ObserverFatal {
    /// Raise an observer-wide failure observed at `site` (BPF load/attach of
    /// the observer, ring setup, output write). Allowlisted callers only.
    pub(crate) fn new(site: &'static str, error: anyhow::Error) -> Self {
        Self { site, error }
    }

    /// Raise an internal invariant breach observed at `site`. Allowlisted
    /// callers only. `detail` carries the failed check / original message
    /// for triage; it never invents per-process facts.
    pub(crate) fn internal(site: &'static str, detail: String) -> Self {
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
        self.error.context(format!("observer-fatal[{}]", self.site))
    }

    /// Lift a batch-channel error at an allowlisted loop site: a typed fatal
    /// rides through unchanged; anything else becomes a fatal at `site`.
    /// Batch functions stay anyhow so terminal `DeferredDiscoveryItem`
    /// control flow is untouched; this is the only anyhow -> fatal edge, and
    /// `site` must be a string literal from the allowlist (pinned by the
    /// mechanical test). Callers must not `.context(...)` typed fatals
    /// before this: only the outermost error downcasts.
    pub(crate) fn lift_loop_error(site: &'static str, error: anyhow::Error) -> Self {
        match error.downcast::<ObserverFatal>() {
            Ok(fatal) => fatal,
            Err(error) => Self::new(site, error),
        }
    }

    /// Test-only fatal at the fixed `test` site. `#[cfg(test)]`-gated so the
    /// compiler rejects any production use; the allowlist test never sees
    /// this constructor (it scans only `new`/`internal`).
    #[cfg(test)]
    pub(crate) fn for_test(detail: String) -> Self {
        Self::internal("test", detail)
    }

    /// Test-only lift: a typed fatal rides through, anything else becomes a
    /// fatal at the fixed `test` site. For test wrappers around converted
    /// production calls.
    #[cfg(test)]
    pub(crate) fn lift_test(error: anyhow::Error) -> Self {
        match error.downcast::<ObserverFatal>() {
            Ok(fatal) => fatal,
            Err(error) => Self::new("test", error),
        }
    }
}

impl fmt::Display for ObserverFatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "observer-fatal[{}]: {:#}", self.site, self.error)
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
            "loop:stdout",
            anyhow::anyhow!("broken pipe").context("flushing"),
        );
        let text = format!("{fatal}");
        assert!(text.starts_with("observer-fatal[loop:stdout]:"), "{text}");
        assert!(text.contains("broken pipe"), "{text}");
    }

    #[test]
    fn internal_marks_invariant_breach() {
        let fatal = ObserverFatal::internal("classify_loader_step_error", "x".to_string());
        assert!(
            format!("{fatal}").contains("internal invariant breach"),
            "{fatal}"
        );
    }

    #[test]
    fn lift_preserves_typed_fatal_verbatim() {
        let fatal = ObserverFatal::new("loop:stdout", anyhow::anyhow!("eof"));
        let lifted =
            ObserverFatal::lift_loop_error("loop:drain-rounds", anyhow::Error::from(fatal));
        // The original site survives: the lift never re-tags a typed fatal.
        assert_eq!(format!("{lifted}"), "observer-fatal[loop:stdout]: eof");
    }

    #[test]
    fn lift_tags_untyped_errors_at_site() {
        let lifted =
            ObserverFatal::lift_loop_error("loop:drain-rounds", anyhow::anyhow!("ring torn"));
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
        let fatal = ObserverFatal::new("loop:stdout", anyhow::anyhow!("eof"));
        let error = fatal.into_inner();
        let text = format!("{error:#}");
        assert!(text.contains("observer-fatal[loop:stdout]"), "{text}");
        assert!(text.contains("eof"), "{text}");
    }
}

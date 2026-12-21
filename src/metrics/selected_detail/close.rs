//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/selected_detail.rs

use super::*;

/// The after bracket for [`close_detail_window`]: the driver's final
/// successful-observe seq plus the collection mode and, when the final
/// broad read was accepted, that read. `read: None` is the explicit
/// failed-acquisition boundary: the last accepted seq brackets the
/// close but must never masquerade as a fresh after-read. The read
/// stays metrics-private (`CounterRead` is a collector type): only
/// metrics code builds brackets, from live or injected reads.
/// `before_kernel` is the before read's kernel evidence as one typed
/// value: kernel loss compares the after read's cells against it (and
/// its unknown flag), so unchanged cumulative counts match. Carrying
/// the pair as one value keeps them consistent at the production
/// seams; `KernelEvidence` fields are public, so a test seam can
/// still build a mixed value directly.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CloseBracket<'a> {
    pub(super) seq_after: u64,
    pub(super) mode: CounterMode,
    pub(super) read: Option<&'a CounterRead>,
    pub(super) before_kernel: super::super::KernelEvidence,
}

impl<'a> CloseBracket<'a> {
    pub(in crate::metrics) fn new(
        seq_after: u64,
        mode: CounterMode,
        read: Option<&'a CounterRead>,
        before_kernel: super::super::KernelEvidence,
    ) -> Self {
        Self {
            seq_after,
            mode,
            read,
            before_kernel,
        }
    }
}

/// How the after bracket checked against the live close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseBracketVerdict {
    /// The after read is fresh for this broad (generation, rows, mode
    /// and health match the close, and no kernel loss landed inside
    /// the window), so it brackets the close.
    Matched,
    /// No accepted final read (acquisition failed): the lineage still
    /// delivers with the live after-mark, but the read bracket is
    /// explicitly unavailable.
    AfterUnavailable,
    /// The offered after read does not bracket this close. The static
    /// names the first mismatch (`generation`, `rows`, `mode`,
    /// `read_failed`, `health`, `kernel`, or `rejected`); the close
    /// still delivers its true live marks, and the report carries the
    /// defect — never a quiet mismatch.
    Mismatched(&'static str),
}

/// A closed window: the lineage joining detail rows to broad rows,
/// the first broad-identity drift if any, the bracketing successful-
/// observe seqs, the after-bracket verdict, and — when the final
/// acquisition was freshly accepted — its receipt with that
/// interval's deltas for aggregate rendering. Carries no combined
/// totals: broad intervals render only from their own broad reads,
/// detail only from the child's own stream.
#[derive(Debug)]
pub(crate) struct DetailCloseReport {
    pub(crate) lineage: CounterDetailLineage,
    pub(crate) drift: Option<DetailToggleDrift>,
    pub(crate) seq_before: u64,
    pub(crate) seq_after: u64,
    pub(crate) bracket: CloseBracketVerdict,
    pub(crate) after_receipt: Option<AcceptedBracket>,
}

/// Why a collecting close refused, with the after bracket it accepted
/// before the refusal. A fresh acceptance carries `Some` with that
/// interval's deltas for aggregate rendering; unavailable and
/// mismatched acceptances carry `None` — never silent zeros. The
/// bracketing seqs and verdict travel with the refusal so the driver
/// ledgers the true close boundary without fabricating a lineage.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DetailCloseRefusal {
    pub(crate) refusal: DetailToggleRefusal,
    pub(crate) after_receipt: Option<AcceptedBracket>,
    pub(crate) bracket: CloseBracketVerdict,
    pub(crate) seq_before: u64,
    pub(crate) seq_after: u64,
}

/// Map a session-path after acceptance to its close verdict plus the
/// preserved after receipt: `Fresh` stays `Matched` with its
/// interval; `Unavailable` and `Mismatched` carry no receipt (never
/// a fabricated delta). Shared by [`close_detail_window`] and its
/// twins (the live close needs running maps; twins drive this
/// mapping with receipts from [`accept_after_bracket`]).
pub(super) fn map_after_acceptance(
    acceptance: AfterBracketAcceptance,
) -> (CloseBracketVerdict, Option<AcceptedBracket>) {
    match acceptance {
        AfterBracketAcceptance::Fresh(receipt) => (CloseBracketVerdict::Matched, Some(receipt)),
        AfterBracketAcceptance::Unavailable => (CloseBracketVerdict::AfterUnavailable, None),
        AfterBracketAcceptance::Mismatched(reason) => {
            (CloseBracketVerdict::Mismatched(reason), None)
        }
    }
}

/// Phase 3 (driver tick): close exactly once, after the child's own
/// terminal state is genuine (installed lane wound down / disposal
/// settled / reclaim settled). Consumes the window; the after-mark
/// comes from live banks, and the after acquisition is observed
/// through the bracket collector (R2-D2-C): a fresh acceptance
/// assigns the close seq, a failed final acquisition closes with an
/// explicit unavailable bracket, and a rejected one is disclosed as
/// mismatched — the last accepted read never masquerades as fresh. A
/// quarantined close refuses with no lineage (the driver records a
/// [`render_close_refused_row`] entry instead) — never a fabricated
/// after-mark. The driver performs the live after read and passes it
/// as `source`; unit tests pass a scripted read with [`BanksBroad`].
/// Production `&Session` and test `BanksBroad` run this SAME body via
/// [`BroadSession`]. `seq` advances on acceptance even when the close
/// then refuses (only unavailable/mismatched leave `seq` untouched).
/// A close refusal after a fresh acceptance carries `Some` with that
/// interval's deltas; unavailable/mismatched carry `None` — never
/// silent zeros. The verdict and both sequence boundaries travel with
/// every close refusal without inventing lineage. STAGED (6.15): the
/// driver packet calls this with its live read; unit coverage runs
/// this same body with staged banks.
#[allow(clippy::too_many_arguments)]
// One driver orchestration over all retained inputs; the bracket collector and seq travel together.
#[allow(clippy::result_large_err)] // Cold refuse path: the failure returns the accepted after receipt for aggregate rendering.
pub(in crate::metrics) fn close_detail_window<B: BroadSession>(
    window: CounterDetailWindow,
    broad: &B,
    broad_plan: &AttachPlan,
    mode: CounterMode,
    brackets: &mut BroadBracketCollector,
    seq: &mut u64,
    source: Result<CounterRead, ReadStage>,
) -> Result<DetailCloseReport, DetailCloseRefusal> {
    let seq_before = window.mark_before().seq;
    // The after acquisition when the final scrape runs: observed
    // through the collector, with the close seq assigned only on
    // actual acceptance.
    let acceptance =
        accept_after_bracket(brackets, source, broad_plan, mode, broad.generation(), seq);
    let (bracket, after_receipt) = map_after_acceptance(acceptance);
    // On rejection `seq` is untouched: the last accepted seq brackets
    // the close, explicitly not fresh.
    let seq_after = *seq;
    let (lineage, drift) = match broad.close_window(window, seq_after) {
        Ok(ok) => ok,
        Err(refusal) => {
            return Err(DetailCloseRefusal {
                refusal,
                after_receipt,
                bracket,
                seq_before,
                seq_after,
            });
        }
    };
    Ok(DetailCloseReport {
        lineage,
        drift,
        seq_before,
        seq_after,
        bracket,
        after_receipt,
    })
}

/// Banks-level phase 3 with an injected after bracket: the unit seam
/// for the full close matrix (live Session/maps are unavailable to
/// unit tests). Production reaches the same shared verdict through
/// [`close_detail_window`], with the driver performing the live after
/// read and passing it as `source`.
pub(in crate::metrics) fn close_detail_window_on_banks(
    window: CounterDetailWindow,
    banks: &CounterBanks,
    generation: NonZeroU64,
    broad_plan: &AttachPlan,
    bracket: &CloseBracket<'_>,
) -> Result<DetailCloseReport, DetailToggleRefusal> {
    let verdict = verify_after_bracket(bracket, generation, broad_plan);
    let seq_before = window.mark_before().seq;
    // The close always delivers its true live marks; a defective
    // bracket is reported in the verdict, never fixed up or hidden.
    // The banks-level seam observes no collector, so it carries no
    // after receipt (never a fabricated interval).
    let (lineage, drift) = window.close(banks, generation, bracket.seq_after)?;
    Ok(DetailCloseReport {
        lineage,
        drift,
        seq_before,
        seq_after: bracket.seq_after,
        bracket: verdict,
        after_receipt: None,
    })
}

/// Banks-level phase 3 with collector observation: the unit seam for
/// accepted-after-then-refusal (live Session/maps are unavailable to
/// unit tests). Delegates to the SAME [`close_detail_window`] body
/// production runs via [`BroadSession`], with staged banks and the
/// scripted generation — never an independent duplicate.
#[allow(clippy::too_many_arguments)] // Test seam mirroring the driver orchestration above.
#[allow(clippy::result_large_err)] // Cold refuse path: the failure returns the accepted after receipt for aggregate rendering.
pub(in crate::metrics) fn close_detail_window_on_banks_collecting(
    window: CounterDetailWindow,
    banks: &CounterBanks,
    broad_plan: &AttachPlan,
    brackets: &mut BroadBracketCollector,
    seq: &mut u64,
    source: Result<CounterRead, ReadStage>,
    mode: CounterMode,
    generation: NonZeroU64,
) -> Result<DetailCloseReport, DetailCloseRefusal> {
    let broad = BanksBroad {
        banks: Some(banks),
        facts: BroadToggleFacts {
            generation,
            stopped: false,
        },
    };
    close_detail_window(window, &broad, broad_plan, mode, brackets, seq, source)
}

/// The first defect of an offered after read, if any (generation,
/// mode, failed rows, unhealthy signals, interval loss, foreign
/// rows), shared by the banks-level verdict and the session path's
/// acceptance. Kernel loss compares the after read's cells against
/// the before vector: unchanged cumulative counts match.
pub(super) fn after_bracket_mismatch(
    read: &CounterRead,
    mode: CounterMode,
    generation: NonZeroU64,
    broad_plan: &AttachPlan,
    before_kernel: &super::super::KernelEvidence,
) -> Option<&'static str> {
    let view = read.view();
    if view.generation != generation {
        return Some("generation");
    }
    if view.mode != mode {
        return Some("mode");
    }
    let rows = match view.rows {
        Ok(rows) => rows,
        Err(_) => return Some("read_failed"),
    };
    if let Some(reason) = bracket_health_defect(view) {
        return Some(reason);
    }
    if let Some(reason) = bracket_loss_mismatch(before_kernel, view) {
        return Some(reason);
    }
    if !bracket_rows_match_plan(rows, broad_plan) {
        return Some("rows");
    }
    None
}

/// The shared after-bracket verdict both close paths report: the
/// offered read must be fresh for this broad (generation, rows, mode,
/// health and interval loss all agree) for
/// [`CloseBracketVerdict::Matched`]; no offered read is
/// [`CloseBracketVerdict::AfterUnavailable`]; anything else names its
/// first mismatch.
pub(in crate::metrics) fn verify_after_bracket(
    bracket: &CloseBracket<'_>,
    generation: NonZeroU64,
    broad_plan: &AttachPlan,
) -> CloseBracketVerdict {
    let Some(read) = bracket.read else {
        return CloseBracketVerdict::AfterUnavailable;
    };
    match after_bracket_mismatch(
        read,
        bracket.mode,
        generation,
        broad_plan,
        &bracket.before_kernel,
    ) {
        None => CloseBracketVerdict::Matched,
        Some(reason) => CloseBracketVerdict::Mismatched(reason),
    }
}

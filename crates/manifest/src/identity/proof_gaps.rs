//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Capture-visible proof-gap names: why a proof stayed unproven,
//! classified from the proof's own fixed texts.

/// Why a proof stayed unproven, as a fixed capture-visible name:
/// the drain files one gap row per name plus the aggregate count.
/// No paths, no file bytes, no lengths — the names alone file the
/// capture gap; the full reason stays in drain telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofGapReason {
    /// A file past the byte retention whose tables the held prefix
    /// could not establish.
    PastRetention,
    /// Fetched tables whose section and dynamic-segment views
    /// disagree (decoys, truncation).
    ScatteredDoubt,
    /// An exports witness that faulted mid-walk.
    WitnessFault,
    /// The per-open hash-work budget ran out mid-proof (a hostile
    /// chain): the proof doubted on spend, never on disagreement.
    HashBudgetExhausted,
    /// Anything else that refused examination: gate refusals, parse
    /// failures, I/O errors, torn reads.
    Refused,
}

/// Classifies a proof reason into its capture-visible gap name. The
/// drain wraps every proof failure in `identify failed: `, so the
/// match sees through that prefix. The prefixes are the proof's own
/// fixed texts, pinned by unit tests against real proof output: a
/// reworded reason breaks loudly there instead of silently
/// misfiling its gaps as refused.
pub fn proof_gap_reason(reason: &str) -> ProofGapReason {
    let inner = reason.strip_prefix("identify failed: ").unwrap_or(reason);
    // A scattered attempt that examined the file names the cause
    // better than the standing prefix: disagreement (or a faulted
    // witness) misfiles as past-retention otherwise. A refused
    // attempt (torn reads, corrupt tables, I/O errors) names no
    // cause, so the prefix story — exports past the retention
    // unproven — stands.
    if let Some((_, attempt)) = inner.rsplit_once("; scattered proof unproven: ") {
        let cause = classify_proof_text(attempt);
        if cause != ProofGapReason::Refused {
            return cause;
        }
    }
    classify_proof_text(inner)
}

/// The fixed proof texts to their capture-visible names: the bare
/// witness fault (prefix walk) and the scattered witness fault both
/// faulted mid-walk; a bare scattered verdict disagrees.
fn classify_proof_text(inner: &str) -> ProofGapReason {
    if inner.contains("hash-work budget was exhausted") {
        ProofGapReason::HashBudgetExhausted
    } else if inner.starts_with("exports witness is incomplete")
        || inner.starts_with("scattered proof only: the exports witness is incomplete")
    {
        ProofGapReason::WitnessFault
    } else if inner.starts_with("prefix proof only:") {
        ProofGapReason::PastRetention
    } else if inner.starts_with("scattered proof only:") {
        ProofGapReason::ScatteredDoubt
    } else {
        ProofGapReason::Refused
    }
}

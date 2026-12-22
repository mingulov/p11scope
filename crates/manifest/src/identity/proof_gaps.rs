//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Why a proof stayed unproven, as typed records the proof itself
//! emits: the capture-visible gap name, and for a refusal the step
//! that refused.

/// Why a proof stayed unproven, as a fixed capture-visible name:
/// the drain files one gap row per name plus the aggregate count.
/// The capture's default output carries the name only; the file and
/// the full reason go to the `-v` line (see [`ProofRefusal`]).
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
    /// Anything else that refused examination, with the refusing step.
    Refused(RefusalCause),
}

/// The step that refused a file's examination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCause {
    /// The file's metadata could not be read, or it is not a regular file.
    Stat,
    /// A read of the file failed.
    Read,
    /// The pre-parse gate: not an ELF object, or a table over its cap.
    Tables,
    /// The parser refused the bytes or the loadable segments.
    Parse,
    /// Too many duplicate export names.
    DuplicateExports,
    /// The function start list could not be built.
    FunctionStarts,
    /// The ranged reads past the byte retention refused.
    Scattered,
    /// No dynamic symbol table was found in the whole file.
    NoSymbolTable,
    /// The section and dynamic-segment views of the tables disagree.
    ViewsDisagree,
    /// A wanted name matches a symbol outside the export whitelist.
    UncoveredName,
    /// A found export does not resolve through the loader's hash table.
    Unresolvable,
    /// The file kept changing while it was examined.
    Changing,
}

impl ProofGapReason {
    /// The fixed name printed on the `-v` line.
    pub fn name(self) -> &'static str {
        match self {
            Self::PastRetention => "past-retention",
            Self::ScatteredDoubt => "scattered-views-disagree",
            Self::WitnessFault => "witness-fault",
            Self::HashBudgetExhausted => "hash-budget-exhausted",
            Self::Refused(cause) => cause.name(),
        }
    }
}

impl RefusalCause {
    /// The fixed name printed on the `-v` line.
    pub fn name(self) -> &'static str {
        match self {
            Self::Stat => "stat-failed",
            Self::Read => "read-failed",
            Self::Tables => "table-gate",
            Self::Parse => "parse-refused",
            Self::DuplicateExports => "duplicate-exports",
            Self::FunctionStarts => "function-starts",
            Self::Scattered => "ranged-reads-refused",
            Self::NoSymbolTable => "no-symbol-table",
            Self::ViewsDisagree => "views-disagree",
            Self::UncoveredName => "uncovered-name",
            Self::Unresolvable => "unresolvable-export",
            Self::Changing => "file-changing",
        }
    }
}

/// One unproven examination: the gap it files and the full reason.
/// The reason is for people to read; nothing decides from its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRefusal {
    pub gap: ProofGapReason,
    pub detail: String,
}

impl ProofRefusal {
    pub fn refused(cause: RefusalCause, detail: impl Into<String>) -> Self {
        Self {
            gap: ProofGapReason::Refused(cause),
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for ProofRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

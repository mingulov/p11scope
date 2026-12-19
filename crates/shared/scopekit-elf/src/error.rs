//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed ELF refusals. Every variant is one legacy refusal text from the
//! in-tree parser; [`ElfError::reason`] reproduces that text byte for
//! byte, so gaps, caches and disclosures keyed on the text keep their
//! identity across the switch-over.

use std::fmt::{Display, Formatter};

/// One refusal from an ELF parse or bounded ELF span read.
///
/// Variants group by legacy site: header-table caps (`ProgramTableTooBig`,
/// `SectionTableTooBig`), whole-window dynamic-span refusals (`DynsymSpan`,
/// `DynstrSpan`, `DynamicSpan`, `TablesSpan`), pre-parse format refusals
/// (`NotElf`, `NotElfBare`, `Unparseable`, `NotLittleEndian`), structural
/// refusals (segments, interpreter, symbols, dynamic table), I/O failures
/// (`Metadata`, `Read`, `MappedBoundExceeded`, `NotRegularFile`,
/// `BoundedPread*`, `StrtabRead`), the
/// retained-executable interpreter path (`Retained*`, `Interp*`), the
/// loader state address (`LoaderStateOverflow`), and the build-id read
/// (`BuildIdRead`, whose reason is the parser's detail verbatim — the
/// caller prefixes it, as the in-tree identity inspection does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    /// `ELF program-header table is {table_bytes} bytes; limit is
    /// {MAX_PROGRAM_TABLE_BYTES}`.
    ProgramTableTooBig { table_bytes: u64 },
    /// `ELF section-header table is {table_bytes} bytes; limit is
    /// {MAX_SECTION_TABLE_BYTES}`.
    SectionTableTooBig { table_bytes: u64 },
    /// `ELF dynamic-symbol table is {span_bytes} bytes; limit is
    /// {window_bytes}`.
    DynsymSpan { span_bytes: u64, window_bytes: u64 },
    /// `ELF dynamic-string table is {span_bytes} bytes; limit is
    /// {window_bytes}`.
    DynstrSpan { span_bytes: u64, window_bytes: u64 },
    /// `ELF dynamic table is {span_bytes} bytes; limit is {window_bytes}`.
    DynamicSpan { span_bytes: u64, window_bytes: u64 },
    /// `ELF tables are {table_bytes} bytes; limit is {window_bytes}`.
    TablesSpan { table_bytes: u64, window_bytes: u64 },
    /// `not an ELF object ({format})`, where `format` is the detected
    /// container format (`Pe`, `MachO`, `Coff`, `Xcoff`, or the parsed
    /// object's format).
    NotElf { format: String },
    /// Bare `not an ELF object` (the unreachable defense-in-depth arm of
    /// the interpreter reader, kept for parity).
    NotElfBare,
    /// `not parseable as an ELF object: {detail}`.
    Unparseable { detail: String },
    /// `not a little-endian ELF object`.
    NotLittleEndian,
    /// `not a conventional x86 Linux ELF object (class {64|32},
    /// architecture {architecture}); x32, class/machine mismatches and
    /// foreign architectures are refused`.
    Unconventional { is_64: bool, architecture: String },
    /// `segment virtual-address range overflows u64`.
    SegmentVaddrOverflow,
    /// `segment file range overflows u64`.
    SegmentFileRangeOverflow,
    /// `segment file range extends past the ELF bytes`.
    SegmentPastEnd,
    /// `ELF contains more than one PT_INTERP segment`.
    MultipleInterp,
    /// `malformed PT_INTERP file range`.
    MalformedInterpRange,
    /// `PT_INTERP length {len} is outside 1..={MAX_INTERPRETER_BYTES}`.
    InterpLength { len: usize },
    /// `PT_INTERP is not terminated by one trailing NUL` (shared by the
    /// snapshot interpreter and the retained-executable reader).
    InterpUnterminated,
    /// `PT_INTERP contains an empty path or embedded NUL`.
    InterpEmptyOrEmbeddedNul,
    /// `PT_INTERP offset does not fit usize`.
    InterpOffsetTooBig,
    /// `PT_INTERP range overflows usize`.
    InterpRangeOverflow,
    /// `ELF contains duplicate definitions of symbol {name:?}`.
    DuplicateSymbol { name: String },
    /// `symbol size does not fit u64`.
    SymbolSizeTooBig,
    /// `symbol {name:?} memory range overflows u64`.
    SymbolRangeOverflow { name: String },
    /// `metadata failed: {detail}`.
    Metadata { detail: String },
    /// `read failed: {detail}`.
    Read { detail: String },
    /// `file length {len} exceeds reserved byte bound {max}` (the raw-scan
    /// entry's bare text, without the `read failed: ` prefix). The name
    /// predates the v0.8.1 owner's retained reads; the text is the
    /// owner's.
    MappedBoundExceeded { len: u64, max: u64 },
    /// `not a regular file`: the owner reads only regular files.
    NotRegularFile,
    /// `invalid ELF dynamic table`.
    InvalidDynamicTable,
    /// `invalid DT_NEEDED string`.
    InvalidNeededString,
    /// `DT_NEEDED name is not valid UTF-8`.
    NeededNotUtf8,
    /// `bounded ELF pread ended before the requested bytes`.
    BoundedPreadShort,
    /// `bounded ELF pread failed: {detail}`.
    BoundedPreadFailed { detail: String },
    /// `bounded ELF read offset overflowed`.
    BoundedPreadOffsetOverflow,
    /// `retained executable has an unsupported ELF class`.
    RetainedUnsupportedClass,
    /// `retained executable is not a supported conventional x86 ELF`.
    RetainedUnsupportedElf,
    /// `retained executable has a noncanonical program-header layout`.
    RetainedNoncanonicalLayout,
    /// `retained executable has no bounded ordinary program-header table`.
    RetainedNoPhdrTable,
    /// `retained executable program-header table is too large`.
    RetainedPhdrTooLarge,
    /// `retained executable program-header table is out of bounds`.
    RetainedPhdrOutOfBounds,
    /// `retained executable has more than one PT_INTERP`.
    RetainedMultipleInterp,
    /// `PT_INTERP length does not fit usize`.
    InterpLengthTooBig,
    /// `PT_INTERP length is outside the bounded range`.
    RetainedInterpLength,
    /// `PT_INTERP range is out of bounds`.
    RetainedInterpOutOfBounds,
    /// `PT_INTERP is not one nonempty absolute path`.
    RetainedInterpNotAbsolute,
    /// `loader r_state address overflows u64`.
    LoaderStateOverflow,
    /// A build-id read failure: the reason is the parser's detail
    /// verbatim, and the caller prefixes it (the in-tree inspection
    /// files `build-id read failed: {detail}`).
    BuildIdRead { detail: String },
    /// `{phase}: {detail}` from the dynamic string-table prefilter read.
    StrtabRead { phase: StrtabPhase, detail: String },
    /// An owner refusal with no typed variant here (the section/dynamic
    /// agreement, flood, proof-budget and ranged-read refusals the
    /// v0.8.1 owner added): the owner's text, verbatim.
    Refusal { reason: String },
}

/// Which span read of the dynamic string-table prefilter failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrtabPhase {
    /// The ELF header read.
    Ehdr,
    /// The program-header table read.
    Phdr,
    /// The dynamic-array read.
    Dynamic,
    /// The string-table read.
    Strtab,
    /// The hash-reached dynamic-symbol read.
    Symbols,
}

impl Display for StrtabPhase {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            StrtabPhase::Ehdr => "ehdr",
            StrtabPhase::Phdr => "phdr",
            StrtabPhase::Dynamic => "dynamic",
            StrtabPhase::Strtab => "strtab",
            StrtabPhase::Symbols => "symbols",
        };
        formatter.write_str(text)
    }
}

impl ElfError {
    /// The legacy refusal text, byte for byte. Gaps, per-identity caches
    /// and disclosures keyed on these texts keep their identity.
    pub fn reason(&self) -> String {
        match self {
            ElfError::ProgramTableTooBig { table_bytes } => format!(
                "ELF program-header table is {table_bytes} bytes; limit is {}",
                crate::MAX_PROGRAM_TABLE_BYTES
            ),
            ElfError::SectionTableTooBig { table_bytes } => format!(
                "ELF section-header table is {table_bytes} bytes; limit is {}",
                crate::MAX_SECTION_TABLE_BYTES
            ),
            ElfError::DynsymSpan {
                span_bytes,
                window_bytes,
            } => format!("ELF dynamic-symbol table is {span_bytes} bytes; limit is {window_bytes}"),
            ElfError::DynstrSpan {
                span_bytes,
                window_bytes,
            } => format!("ELF dynamic-string table is {span_bytes} bytes; limit is {window_bytes}"),
            ElfError::DynamicSpan {
                span_bytes,
                window_bytes,
            } => format!("ELF dynamic table is {span_bytes} bytes; limit is {window_bytes}"),
            ElfError::TablesSpan {
                table_bytes,
                window_bytes,
            } => format!("ELF tables are {table_bytes} bytes; limit is {window_bytes}"),
            ElfError::NotElf { format } => format!("not an ELF object ({format})"),
            ElfError::NotElfBare => "not an ELF object".to_string(),
            ElfError::Unparseable { detail } => {
                format!("not parseable as an ELF object: {detail}")
            }
            ElfError::NotLittleEndian => "not a little-endian ELF object".to_string(),
            ElfError::Unconventional {
                is_64,
                architecture,
            } => format!(
                "not a conventional x86 Linux ELF object (class {}, architecture {architecture}); \
                 x32, class/machine mismatches and foreign architectures are refused",
                if *is_64 { 64 } else { 32 }
            ),
            ElfError::SegmentVaddrOverflow => {
                "segment virtual-address range overflows u64".to_string()
            }
            ElfError::SegmentFileRangeOverflow => "segment file range overflows u64".to_string(),
            ElfError::SegmentPastEnd => "segment file range extends past the ELF bytes".to_string(),
            ElfError::MultipleInterp => "ELF contains more than one PT_INTERP segment".to_string(),
            ElfError::MalformedInterpRange => "malformed PT_INTERP file range".to_string(),
            ElfError::InterpLength { len } => {
                format!(
                    "PT_INTERP length {len} is outside 1..={}",
                    crate::owner::elf::MAX_INTERPRETER_BYTES
                )
            }
            ElfError::InterpUnterminated => {
                "PT_INTERP is not terminated by one trailing NUL".to_string()
            }
            ElfError::InterpEmptyOrEmbeddedNul => {
                "PT_INTERP contains an empty path or embedded NUL".to_string()
            }
            ElfError::InterpOffsetTooBig => "PT_INTERP offset does not fit usize".to_string(),
            ElfError::InterpRangeOverflow => "PT_INTERP range overflows usize".to_string(),
            ElfError::DuplicateSymbol { name } => {
                format!("ELF contains duplicate definitions of symbol {name:?}")
            }
            ElfError::SymbolSizeTooBig => "symbol size does not fit u64".to_string(),
            ElfError::SymbolRangeOverflow { name } => {
                format!("symbol {name:?} memory range overflows u64")
            }
            ElfError::Metadata { detail } => format!("metadata failed: {detail}"),
            ElfError::Read { detail } => format!("read failed: {detail}"),
            ElfError::MappedBoundExceeded { len, max } => {
                format!("file length {len} exceeds reserved byte bound {max}")
            }
            ElfError::NotRegularFile => "not a regular file".to_string(),
            ElfError::InvalidDynamicTable => "invalid ELF dynamic table".to_string(),
            ElfError::InvalidNeededString => "invalid DT_NEEDED string".to_string(),
            ElfError::NeededNotUtf8 => "DT_NEEDED name is not valid UTF-8".to_string(),
            ElfError::BoundedPreadShort => {
                "bounded ELF pread ended before the requested bytes".to_string()
            }
            ElfError::BoundedPreadFailed { detail } => {
                format!("bounded ELF pread failed: {detail}")
            }
            ElfError::BoundedPreadOffsetOverflow => {
                "bounded ELF read offset overflowed".to_string()
            }
            ElfError::RetainedUnsupportedClass => {
                "retained executable has an unsupported ELF class".to_string()
            }
            ElfError::RetainedUnsupportedElf => {
                "retained executable is not a supported conventional x86 ELF".to_string()
            }
            ElfError::RetainedNoncanonicalLayout => {
                "retained executable has a noncanonical program-header layout".to_string()
            }
            ElfError::RetainedNoPhdrTable => {
                "retained executable has no bounded ordinary program-header table".to_string()
            }
            ElfError::RetainedPhdrTooLarge => {
                "retained executable program-header table is too large".to_string()
            }
            ElfError::RetainedPhdrOutOfBounds => {
                "retained executable program-header table is out of bounds".to_string()
            }
            ElfError::RetainedMultipleInterp => {
                "retained executable has more than one PT_INTERP".to_string()
            }
            ElfError::InterpLengthTooBig => "PT_INTERP length does not fit usize".to_string(),
            ElfError::RetainedInterpLength => {
                "PT_INTERP length is outside the bounded range".to_string()
            }
            ElfError::RetainedInterpOutOfBounds => "PT_INTERP range is out of bounds".to_string(),
            ElfError::RetainedInterpNotAbsolute => {
                "PT_INTERP is not one nonempty absolute path".to_string()
            }
            ElfError::LoaderStateOverflow => "loader r_state address overflows u64".to_string(),
            ElfError::BuildIdRead { detail } => detail.clone(),
            ElfError::StrtabRead { phase, detail } => format!("{phase}: {detail}"),
            ElfError::Refusal { reason } => reason.clone(),
        }
    }

    /// The typed view of one owner refusal text: the variant whose
    /// [`ElfError::reason`] renders exactly `reason`, else
    /// [`ElfError::Refusal`] carrying it verbatim. Total and lossless:
    /// `ElfError::from_owner(text).reason() == text` for every text.
    /// [`ElfError::BuildIdRead`] (an unprefixed detail) is never
    /// produced; its text maps to the variant that renders it or to
    /// `Refusal`.
    pub fn from_owner(reason: String) -> Self {
        match Self::typed(&reason) {
            Some(typed) if typed.reason() == reason => typed,
            _ => ElfError::Refusal { reason },
        }
    }

    /// The candidate variant for `text`, before the exact re-render
    /// check in [`ElfError::from_owner`].
    fn typed(text: &str) -> Option<Self> {
        let fixed = [
            ElfError::NotElfBare,
            ElfError::NotLittleEndian,
            ElfError::SegmentVaddrOverflow,
            ElfError::SegmentFileRangeOverflow,
            ElfError::SegmentPastEnd,
            ElfError::MultipleInterp,
            ElfError::MalformedInterpRange,
            ElfError::InterpUnterminated,
            ElfError::InterpEmptyOrEmbeddedNul,
            ElfError::InterpOffsetTooBig,
            ElfError::InterpRangeOverflow,
            ElfError::SymbolSizeTooBig,
            ElfError::NotRegularFile,
            ElfError::InvalidDynamicTable,
            ElfError::InvalidNeededString,
            ElfError::NeededNotUtf8,
            ElfError::BoundedPreadShort,
            ElfError::BoundedPreadOffsetOverflow,
            ElfError::RetainedUnsupportedClass,
            ElfError::RetainedUnsupportedElf,
            ElfError::RetainedNoncanonicalLayout,
            ElfError::RetainedNoPhdrTable,
            ElfError::RetainedPhdrTooLarge,
            ElfError::RetainedPhdrOutOfBounds,
            ElfError::RetainedMultipleInterp,
            ElfError::InterpLengthTooBig,
            ElfError::RetainedInterpLength,
            ElfError::RetainedInterpOutOfBounds,
            ElfError::RetainedInterpNotAbsolute,
            ElfError::LoaderStateOverflow,
        ];
        if let Some(found) = fixed.into_iter().find(|error| error.reason() == text) {
            return Some(found);
        }
        let number = |text: &str| text.parse::<u64>().ok();
        // `<head><a> bytes; limit is <b>` table refusals.
        let table = |head: &str| -> Option<(u64, u64)> {
            let rest = text.strip_prefix(head)?;
            let (a, b) = rest.split_once(" bytes; limit is ")?;
            Some((number(a)?, number(b)?))
        };
        if let Some((table_bytes, _)) = table("ELF program-header table is ") {
            return Some(ElfError::ProgramTableTooBig { table_bytes });
        }
        if let Some((table_bytes, _)) = table("ELF section-header table is ") {
            return Some(ElfError::SectionTableTooBig { table_bytes });
        }
        if let Some((span_bytes, window_bytes)) = table("ELF dynamic-symbol table is ") {
            return Some(ElfError::DynsymSpan {
                span_bytes,
                window_bytes,
            });
        }
        if let Some((span_bytes, window_bytes)) = table("ELF dynamic-string table is ") {
            return Some(ElfError::DynstrSpan {
                span_bytes,
                window_bytes,
            });
        }
        if let Some((span_bytes, window_bytes)) = table("ELF dynamic table is ") {
            return Some(ElfError::DynamicSpan {
                span_bytes,
                window_bytes,
            });
        }
        if let Some(rest) = text.strip_prefix("ELF tables are ") {
            let (a, b) = rest.split_once(" bytes; limit is ")?;
            return Some(ElfError::TablesSpan {
                table_bytes: number(a)?,
                window_bytes: number(b)?,
            });
        }
        if let Some(rest) = text.strip_prefix("not a conventional x86 Linux ELF object (class ") {
            let (class, rest) = rest.split_once(", architecture ")?;
            let (architecture, _) = rest.split_once("); ")?;
            return Some(ElfError::Unconventional {
                is_64: class == "64",
                architecture: architecture.to_string(),
            });
        }
        if let Some(format) = text
            .strip_prefix("not an ELF object (")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            return Some(ElfError::NotElf {
                format: format.to_string(),
            });
        }
        if let Some(detail) = text.strip_prefix("not parseable as an ELF object: ") {
            return Some(ElfError::Unparseable {
                detail: detail.to_string(),
            });
        }
        let interp_suffix = format!(
            " is outside 1..={}",
            crate::owner::elf::MAX_INTERPRETER_BYTES
        );
        if let Some(len) = text
            .strip_prefix("PT_INTERP length ")
            .and_then(|rest| rest.strip_suffix(interp_suffix.as_str()))
        {
            return Some(ElfError::InterpLength {
                len: len.parse().ok()?,
            });
        }
        // `{name:?}` renders a Rust string literal; only a name whose
        // literal needs no escapes is recovered (the re-render check
        // rejects anything else into `Refusal`).
        let quoted = |rest: &str| {
            rest.strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .map(str::to_string)
        };
        if let Some(name) = text
            .strip_prefix("ELF contains duplicate definitions of symbol ")
            .and_then(quoted)
        {
            return Some(ElfError::DuplicateSymbol { name });
        }
        if let Some(name) = text
            .strip_prefix("symbol ")
            .and_then(|rest| rest.strip_suffix(" memory range overflows u64"))
            .and_then(quoted)
        {
            return Some(ElfError::SymbolRangeOverflow { name });
        }
        if let Some(detail) = text.strip_prefix("metadata failed: ") {
            return Some(ElfError::Metadata {
                detail: detail.to_string(),
            });
        }
        if let Some(rest) = text.strip_prefix("file length ") {
            let (len, max) = rest.split_once(" exceeds reserved byte bound ")?;
            return Some(ElfError::MappedBoundExceeded {
                len: number(len)?,
                max: number(max)?,
            });
        }
        if let Some(detail) = text.strip_prefix("read failed: ") {
            return Some(ElfError::Read {
                detail: detail.to_string(),
            });
        }
        if let Some(detail) = text.strip_prefix("bounded ELF pread failed: ") {
            return Some(ElfError::BoundedPreadFailed {
                detail: detail.to_string(),
            });
        }
        for phase in [
            StrtabPhase::Ehdr,
            StrtabPhase::Phdr,
            StrtabPhase::Dynamic,
            StrtabPhase::Strtab,
            StrtabPhase::Symbols,
        ] {
            if let Some(detail) = text.strip_prefix(&format!("{phase}: ")) {
                return Some(ElfError::StrtabRead {
                    phase,
                    detail: detail.to_string(),
                });
            }
        }
        None
    }

    /// Whether this refusal names an over-cap table: the fixed header
    /// caps plus the whole-window dynamic-span (and walked-total)
    /// refusals. The scan caches exactly these per file identity.
    /// (In-tree `is_table_cap_reason`.)
    pub fn is_table_cap(&self) -> bool {
        crate::owner::elf::is_table_cap_reason(&self.reason())
    }

    /// Whether this refusal names a file refused before any parse:
    /// non-ELF magic (including unknown class and short files), non-ELF
    /// kinds, and big-endian ELF. (In-tree `is_format_refusal_reason`.)
    pub fn is_format_refusal(&self) -> bool {
        crate::owner::elf::is_format_refusal_reason(&self.reason())
    }

    /// Whether this refusal names a hostile flood: a duplicate-export
    /// flood past the per-name bound, or function starts past the
    /// bound. (Owner `is_flood_refusal_reason`.)
    pub fn is_flood_refusal(&self) -> bool {
        crate::owner::elf::is_flood_refusal_reason(&self.reason())
    }

    /// Whether this refusal is cacheable per file identity: over-cap
    /// tables plus the pre-parse format refusals. (In-tree
    /// `is_gate_refusal_reason`.)
    pub fn is_gate_refusal(&self) -> bool {
        crate::owner::elf::is_gate_refusal_reason(&self.reason())
    }
}

impl Display for ElfError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.reason())
    }
}

impl std::error::Error for ElfError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every legacy refusal text, byte for byte. The differential suite
    /// replays these same texts from the in-tree implementation; this
    /// table pins the contract here so a drift fails locally first.
    #[test]
    fn reason_reproduces_every_legacy_text() {
        let cases: Vec<(ElfError, &str)> = vec![
            (
                ElfError::ProgramTableTooBig { table_bytes: 65592 },
                "ELF program-header table is 65592 bytes; limit is 65536",
            ),
            (
                ElfError::SectionTableTooBig {
                    table_bytes: 1048640,
                },
                "ELF section-header table is 1048640 bytes; limit is 1048576",
            ),
            (
                ElfError::DynsymSpan {
                    span_bytes: 70000000,
                    window_bytes: 67108864,
                },
                "ELF dynamic-symbol table is 70000000 bytes; limit is 67108864",
            ),
            (
                ElfError::DynstrSpan {
                    span_bytes: 70000000,
                    window_bytes: 67108864,
                },
                "ELF dynamic-string table is 70000000 bytes; limit is 67108864",
            ),
            (
                ElfError::DynamicSpan {
                    span_bytes: 70000000,
                    window_bytes: 67108864,
                },
                "ELF dynamic table is 70000000 bytes; limit is 67108864",
            ),
            (
                ElfError::TablesSpan {
                    table_bytes: 70000000,
                    window_bytes: 67108864,
                },
                "ELF tables are 70000000 bytes; limit is 67108864",
            ),
            (
                ElfError::NotElf {
                    format: "Pe".to_string(),
                },
                "not an ELF object (Pe)",
            ),
            (ElfError::NotElfBare, "not an ELF object"),
            (
                ElfError::Unparseable {
                    detail: "Unsupported file format".to_string(),
                },
                "not parseable as an ELF object: Unsupported file format",
            ),
            (ElfError::NotLittleEndian, "not a little-endian ELF object"),
            (
                ElfError::Unconventional {
                    is_64: true,
                    architecture: "Aarch64".to_string(),
                },
                "not a conventional x86 Linux ELF object (class 64, architecture Aarch64); x32, class/machine mismatches and foreign architectures are refused",
            ),
            (
                ElfError::Unconventional {
                    is_64: false,
                    architecture: "I386".to_string(),
                },
                "not a conventional x86 Linux ELF object (class 32, architecture I386); x32, class/machine mismatches and foreign architectures are refused",
            ),
            (
                ElfError::SegmentVaddrOverflow,
                "segment virtual-address range overflows u64",
            ),
            (
                ElfError::SegmentFileRangeOverflow,
                "segment file range overflows u64",
            ),
            (
                ElfError::SegmentPastEnd,
                "segment file range extends past the ELF bytes",
            ),
            (
                ElfError::MultipleInterp,
                "ELF contains more than one PT_INTERP segment",
            ),
            (
                ElfError::MalformedInterpRange,
                "malformed PT_INTERP file range",
            ),
            (
                ElfError::InterpLength { len: 5000 },
                "PT_INTERP length 5000 is outside 1..=4096",
            ),
            (
                ElfError::InterpUnterminated,
                "PT_INTERP is not terminated by one trailing NUL",
            ),
            (
                ElfError::InterpEmptyOrEmbeddedNul,
                "PT_INTERP contains an empty path or embedded NUL",
            ),
            (
                ElfError::InterpOffsetTooBig,
                "PT_INTERP offset does not fit usize",
            ),
            (
                ElfError::InterpRangeOverflow,
                "PT_INTERP range overflows usize",
            ),
            (
                ElfError::DuplicateSymbol {
                    name: "dup".to_string(),
                },
                "ELF contains duplicate definitions of symbol \"dup\"",
            ),
            (ElfError::SymbolSizeTooBig, "symbol size does not fit u64"),
            (
                ElfError::SymbolRangeOverflow {
                    name: "big".to_string(),
                },
                "symbol \"big\" memory range overflows u64",
            ),
            (
                ElfError::Metadata {
                    detail: "stale".to_string(),
                },
                "metadata failed: stale",
            ),
            (
                ElfError::Read {
                    detail: "boom".to_string(),
                },
                "read failed: boom",
            ),
            (
                ElfError::MappedBoundExceeded { len: 10, max: 9 },
                "file length 10 exceeds reserved byte bound 9",
            ),
            (ElfError::NotRegularFile, "not a regular file"),
            (ElfError::InvalidDynamicTable, "invalid ELF dynamic table"),
            (ElfError::InvalidNeededString, "invalid DT_NEEDED string"),
            (ElfError::NeededNotUtf8, "DT_NEEDED name is not valid UTF-8"),
            (
                ElfError::BoundedPreadShort,
                "bounded ELF pread ended before the requested bytes",
            ),
            (
                ElfError::BoundedPreadFailed {
                    detail: "EIO".to_string(),
                },
                "bounded ELF pread failed: EIO",
            ),
            (
                ElfError::BoundedPreadOffsetOverflow,
                "bounded ELF read offset overflowed",
            ),
            (
                ElfError::RetainedUnsupportedClass,
                "retained executable has an unsupported ELF class",
            ),
            (
                ElfError::RetainedUnsupportedElf,
                "retained executable is not a supported conventional x86 ELF",
            ),
            (
                ElfError::RetainedNoncanonicalLayout,
                "retained executable has a noncanonical program-header layout",
            ),
            (
                ElfError::RetainedNoPhdrTable,
                "retained executable has no bounded ordinary program-header table",
            ),
            (
                ElfError::RetainedPhdrTooLarge,
                "retained executable program-header table is too large",
            ),
            (
                ElfError::RetainedPhdrOutOfBounds,
                "retained executable program-header table is out of bounds",
            ),
            (
                ElfError::RetainedMultipleInterp,
                "retained executable has more than one PT_INTERP",
            ),
            (
                ElfError::InterpLengthTooBig,
                "PT_INTERP length does not fit usize",
            ),
            (
                ElfError::RetainedInterpLength,
                "PT_INTERP length is outside the bounded range",
            ),
            (
                ElfError::RetainedInterpOutOfBounds,
                "PT_INTERP range is out of bounds",
            ),
            (
                ElfError::RetainedInterpNotAbsolute,
                "PT_INTERP is not one nonempty absolute path",
            ),
            (
                ElfError::LoaderStateOverflow,
                "loader r_state address overflows u64",
            ),
            (
                ElfError::BuildIdRead {
                    detail: "note too short".to_string(),
                },
                "note too short",
            ),
            (
                ElfError::StrtabRead {
                    phase: StrtabPhase::Dynamic,
                    detail: "EIO".to_string(),
                },
                "dynamic: EIO",
            ),
        ];
        assert_eq!(cases.len(), 49, "one row per reason text");
        for (error, expected) in &cases {
            assert_eq!(error.reason(), *expected, "{error:?}");
            assert_eq!(error.to_string(), *expected, "Display for {error:?}");
        }
    }

    #[test]
    fn strtab_phases_render_legacy_names() {
        assert_eq!(StrtabPhase::Ehdr.to_string(), "ehdr");
        assert_eq!(StrtabPhase::Phdr.to_string(), "phdr");
        assert_eq!(StrtabPhase::Dynamic.to_string(), "dynamic");
        assert_eq!(StrtabPhase::Strtab.to_string(), "strtab");
    }

    /// The cacheability predicates partition the variants exactly as the
    /// in-tree prefix matches do over the same texts.
    #[test]
    fn refusal_predicates_match_legacy_prefixes() {
        let table_cap = [
            ElfError::ProgramTableTooBig { table_bytes: 1 },
            ElfError::SectionTableTooBig { table_bytes: 1 },
            ElfError::DynsymSpan {
                span_bytes: 1,
                window_bytes: 0,
            },
            ElfError::DynstrSpan {
                span_bytes: 1,
                window_bytes: 0,
            },
            ElfError::DynamicSpan {
                span_bytes: 1,
                window_bytes: 0,
            },
            ElfError::TablesSpan {
                table_bytes: 1,
                window_bytes: 0,
            },
        ];
        let format = [
            ElfError::NotElf {
                format: "Pe".to_string(),
            },
            ElfError::NotElfBare,
            ElfError::Unparseable {
                detail: "x".to_string(),
            },
            ElfError::NotLittleEndian,
        ];
        for error in table_cap {
            assert!(error.is_table_cap(), "{error:?}");
            assert!(!error.is_format_refusal(), "{error:?}");
            assert!(error.is_gate_refusal(), "{error:?}");
        }
        for error in format {
            assert!(!error.is_table_cap(), "{error:?}");
            assert!(error.is_format_refusal(), "{error:?}");
            assert!(error.is_gate_refusal(), "{error:?}");
        }
        // Everything else is neither (spot-check the neighbors most
        // likely to be misclassified by a prefix match).
        let neither = [
            ElfError::Unconventional {
                is_64: true,
                architecture: "Aarch64".to_string(),
            },
            ElfError::SegmentPastEnd,
            ElfError::Read {
                detail: "x".to_string(),
            },
            ElfError::MappedBoundExceeded { len: 1, max: 0 },
            ElfError::RetainedPhdrTooLarge,
            ElfError::StrtabRead {
                phase: StrtabPhase::Ehdr,
                detail: "x".to_string(),
            },
        ];
        for error in neither {
            assert!(!error.is_table_cap(), "{error:?}");
            assert!(!error.is_format_refusal(), "{error:?}");
            assert!(!error.is_gate_refusal(), "{error:?}");
        }
    }

    #[test]
    fn owner_texts_type_exactly_or_ride_verbatim() {
        // Every owner text the typed variants render comes back as that
        // variant; texts no variant renders (or renders differently)
        // ride `Refusal` verbatim. Lossless both ways.
        let typed = [
            "invalid ELF dynamic table",
            "not a regular file",
            "read failed: Is a directory (os error 21)",
            "file length 10 exceeds reserved byte bound 9",
            "symbol \"big\" memory range overflows u64",
            "PT_INTERP length 5000 is outside 1..=4096",
            "symbols: EIO",
        ];
        for text in typed {
            let error = ElfError::from_owner(text.to_string());
            assert!(
                !matches!(error, ElfError::Refusal { .. }),
                "{text}: {error:?}"
            );
            assert_eq!(error.reason(), text);
        }
        let verbatim = [
            "the section and dynamic-segment views disagree; needed libraries are unproven",
            "export facts unproven: the exports witness is incomplete; exports are unproven",
            // The pre-v0.8.1 mapped text is no owner text any more.
            "file length 10 exceeds reserved mapped-byte bound 9",
            // A typed prefix whose tail does not re-render exactly.
            "PT_INTERP length 05000 is outside 1..=4096",
            "",
        ];
        for text in verbatim {
            assert_eq!(
                ElfError::from_owner(text.to_string()),
                ElfError::Refusal {
                    reason: text.to_string()
                },
                "{text}"
            );
        }
        assert_eq!(
            ElfError::from_owner("not a regular file".to_string()),
            ElfError::NotRegularFile
        );
    }
}

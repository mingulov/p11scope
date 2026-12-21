//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/diagnostics.rs

use super::*;

pub(crate) struct FinishedDiagnostics {
    pub(super) recorder: Recorder,
    pub(super) outcome: DiagnosticOutcome,
}
#[derive(Debug)]
pub(crate) enum ExportError {
    Io(io::Error),
    Serialization(serde_json::Error),
    Cancelled,
    EnvelopeTooLarge,
}
impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Serialization(error) => write!(f, "{error}"),
            Self::Cancelled => f.write_str("diagnostics export cancelled"),
            Self::EnvelopeTooLarge => f.write_str("diagnostics envelope exceeds byte limit"),
        }
    }
}
impl std::error::Error for ExportError {}
impl FinishedDiagnostics {
    pub(crate) fn write_jsonl(
        mut self,
        writer: &mut impl Write,
        view: &impl RetainedIdentityView,
        mut cancel: impl FnMut() -> bool,
    ) -> Result<DiagnosticSummary, ExportError> {
        if cancel() {
            return Err(ExportError::Cancelled);
        }
        let recorder = &mut self.recorder;
        recorder
            .indexes
            .populate(&recorder.ordinary, &recorder.exceptional);
        let mut scratch = LineBuffer::new();
        let header = Header {
            schema: SCHEMA,
            kind: "header",
            tool_version: env!("CARGO_PKG_VERSION"),
            mode: recorder.config.mode,
            scope: recorder.config.scope,
            pid_filter: recorder.config.pid_filter,
            clock_basis: "monotonic_nanoseconds",
            limits: Limits {
                ordinary_records: recorder.config.ordinary_capacity,
                exceptional_records: recorder.config.exceptional_capacity,
                record_bytes: size_of::<DiagnosticRecord>(),
                heap_bytes: recorder.heap_bytes(),
                max_heap_bytes: MAX_HEAP_BYTES,
                max_data_line_bytes: MAX_LINE_BYTES,
                scratch_bytes: SCRATCH_BYTES,
                max_file_bytes: MAX_FILE_BYTES,
                envelope_reserve_bytes: FOOTER_RESERVE,
                label_input_bytes: LABEL_BYTES,
            },
        };
        if !scratch.serialize(&header, SCRATCH_BYTES)? {
            return Err(ExportError::EnvelopeTooLarge);
        }
        writer
            .write_all(scratch.as_bytes())
            .map_err(ExportError::Io)?;
        recorder.summary.bytes_written = scratch.len as u64;
        recorder.summary.retained_spans = [span(&recorder.ordinary), span(&recorder.exceptional)];
        let mut ordinary_position = 0;
        let mut exceptional_position = 0;
        loop {
            let ordinary = recorder.ordinary.at(ordinary_position);
            let exceptional = recorder.exceptional.at(exceptional_position);
            let ordinary_next = match (ordinary, exceptional) {
                (None, None) => break,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(left), Some(right)) => left.seq < right.seq,
            };
            if cancel() {
                return Err(ExportError::Cancelled);
            }
            let (record, position) = if ordinary_next {
                let record = *ordinary.expect("selected retained ordinary record");
                let position = ordinary_position;
                ordinary_position += 1;
                (record, position)
            } else {
                let record = *exceptional.expect("selected retained exceptional record");
                let position = exceptional_position;
                exceptional_position += 1;
                (record, position)
            };
            let application = Label::new(
                record
                    .caller
                    .and_then(|id| view.application(id))
                    .unwrap_or("Unknown executable"),
            );
            let module = Label::new(
                record
                    .module
                    .and_then(|id| view.module(id))
                    .unwrap_or("Unknown module"),
            );
            let projection = project(
                &record,
                &recorder.indexes,
                &recorder.ordinary,
                &recorder.exceptional,
                &application,
                &module,
            );
            let fits = scratch.serialize(&projection, MAX_LINE_BYTES)?;
            if !fits
                || recorder.summary.bytes_written + scratch.len as u64
                    > MAX_FILE_BYTES - FOOTER_RESERVE
            {
                let counts = &mut recorder.summary.kinds[record.kind as usize];
                increment(&mut counts.omitted, &mut recorder.summary.counter_overflow);
                if !fits {
                    increment(
                        &mut recorder.summary.oversized_records,
                        &mut recorder.summary.counter_overflow,
                    );
                }
                recorder.summary.diagnostics_complete = false;
                let ring = if ordinary_next {
                    &mut recorder.ordinary
                } else {
                    &mut recorder.exceptional
                };
                let physical = (ring.start + position) % ring.records.len();
                ring.records[physical].export_omitted = true;
                continue;
            }
            writer
                .write_all(scratch.as_bytes())
                .map_err(ExportError::Io)?;
            increment(
                &mut recorder.summary.records_written,
                &mut recorder.summary.counter_overflow,
            );
            recorder.summary.bytes_written += scratch.len as u64;
        }
        if cancel() {
            return Err(ExportError::Cancelled);
        }
        if recorder.summary.counter_overflow {
            recorder.summary.diagnostics_complete = false;
        }
        let before_footer = recorder.summary.bytes_written;
        // The footer includes its own final byte total. Decimal width stabilizes
        // within two refinements; a fixed limit avoids any unbounded iteration.
        for _ in 0..4 {
            let footer = Footer {
                schema: SCHEMA,
                kind: "footer",
                outcome: self.outcome,
                summary: &recorder.summary,
            };
            if !scratch.serialize(&footer, SCRATCH_BYTES)? {
                return Err(ExportError::EnvelopeTooLarge);
            }
            let total = before_footer + scratch.len as u64;
            if total == recorder.summary.bytes_written {
                break;
            }
            recorder.summary.bytes_written = total;
        }
        if recorder.summary.bytes_written != before_footer + scratch.len as u64
            || recorder.summary.bytes_written > MAX_FILE_BYTES
        {
            return Err(ExportError::EnvelopeTooLarge);
        }
        writer
            .write_all(scratch.as_bytes())
            .map_err(ExportError::Io)?;
        Ok(recorder.summary)
    }
}

pub(super) fn pair_hash(key: NativePairKey) -> u64 {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish()
}
pub(super) fn span(ring: &Ring) -> Option<SequenceSpan> {
    Some(SequenceSpan {
        first: ring.at(0)?.seq,
        last: ring.at(ring.records.len() - 1)?.seq,
    })
}
pub(super) fn retained_sequence(ring: &Ring, seq: u64) -> bool {
    let mut left = 0;
    let mut right = ring.records.len();
    while left < right {
        let middle = left + (right - left) / 2;
        let record = ring.at(middle).expect("bounded ring index");
        if record.seq < seq {
            left = middle + 1;
        } else {
            right = middle;
        }
    }
    ring.at(left)
        .is_some_and(|record| record.seq == seq && !record.export_omitted)
}
#[derive(Clone, Copy)]
pub(super) struct PublicId {
    pub(super) prefix: &'static str,
    pub(super) value: u32,
}
impl std::fmt::Display for PublicId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.prefix, self.value)
    }
}
impl Serialize for PublicId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
pub(super) struct Label {
    pub(super) bytes: [u8; LABEL_BYTES],
    pub(super) len: usize,
    pub(super) truncated: bool,
}
impl Label {
    pub(super) fn new(value: &str) -> Self {
        let mut label = Self {
            bytes: [0; LABEL_BYTES],
            len: 0,
            truncated: false,
        };
        let mut consumed = 0;
        for character in value.chars() {
            if consumed + character.len_utf8() > LABEL_BYTES {
                break;
            }
            consumed += character.len_utf8();
            let mut encoded = [0; 4];
            let text = if character.is_control() {
                "?"
            } else {
                character.encode_utf8(&mut encoded)
            };
            label.bytes[label.len..label.len + text.len()].copy_from_slice(text.as_bytes());
            label.len += text.len();
        }
        label.truncated = consumed < value.len();
        label
    }
    pub(super) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("only encoded UTF-8 copied")
    }
}
pub(super) struct LineBuffer {
    pub(super) bytes: [u8; SCRATCH_BYTES],
    pub(super) len: usize,
    pub(super) limit: usize,
    pub(super) too_large: bool,
}
impl LineBuffer {
    pub(super) fn new() -> Self {
        Self {
            bytes: [0; SCRATCH_BYTES],
            len: 0,
            limit: SCRATCH_BYTES,
            too_large: false,
        }
    }
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
    pub(super) fn serialize(
        &mut self,
        value: &impl Serialize,
        limit: usize,
    ) -> Result<bool, ExportError> {
        self.len = 0;
        self.limit = limit;
        self.too_large = false;
        if let Err(error) = serde_json::to_writer(&mut *self, value) {
            if self.too_large {
                return Ok(false);
            }
            return Err(ExportError::Serialization(error));
        }
        if let Err(error) = self.write_all(b"\n") {
            if self.too_large {
                return Ok(false);
            }
            return Err(ExportError::Io(error));
        }
        Ok(true)
    }
}
impl Write for LineBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.len {
            self.too_large = true;
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[derive(Serialize)]
pub(super) struct Limits {
    pub(super) ordinary_records: usize,
    pub(super) exceptional_records: usize,
    pub(super) record_bytes: usize,
    pub(super) heap_bytes: usize,
    pub(super) max_heap_bytes: usize,
    pub(super) max_data_line_bytes: usize,
    pub(super) scratch_bytes: usize,
    pub(super) max_file_bytes: u64,
    pub(super) envelope_reserve_bytes: u64,
    pub(super) label_input_bytes: usize,
}
#[derive(Serialize)]
pub(super) struct Header {
    pub(super) schema: &'static str,
    pub(super) kind: &'static str,
    pub(super) tool_version: &'static str,
    pub(super) mode: CaptureMode,
    pub(super) scope: DiagnosticScope,
    pub(super) pid_filter: Option<u32>,
    pub(super) clock_basis: &'static str,
    pub(super) limits: Limits,
}
#[derive(Serialize)]
pub(super) struct Footer<'a> {
    pub(super) schema: &'static str,
    pub(super) kind: &'static str,
    #[serde(flatten)]
    pub(super) outcome: DiagnosticOutcome,
    #[serde(flatten)]
    pub(super) summary: &'a DiagnosticSummary,
}
#[derive(Serialize)]
pub(super) struct Reference {
    pub(super) seq: u64,
    pub(super) status: &'static str,
}
pub(super) fn reference(
    seq: Option<u64>,
    current: u64,
    ordinary: &Ring,
    exceptional: &Ring,
) -> Option<Reference> {
    let seq = seq?;
    let retained =
        seq < current && (retained_sequence(ordinary, seq) || retained_sequence(exceptional, seq));
    Some(Reference {
        seq,
        status: if retained { "retained" } else { "not_retained" },
    })
}
#[derive(Serialize)]
pub(super) struct DiagnosticLine<'a> {
    pub(super) schema: &'static str,
    pub(super) seq: u64,
    pub(super) kind: DiagnosticKind,
    pub(super) application: &'a str,
    pub(super) application_truncated: bool,
    pub(super) pid: Option<u32>,
    pub(super) incarnation: Option<u64>,
    pub(super) caller: Option<PublicId>,
    pub(super) module: &'a str,
    pub(super) module_truncated: bool,
    pub(super) module_id: Option<PublicId>,
    pub(super) pair: Option<PublicId>,
    pub(super) read: Option<PublicId>,
    pub(super) epoch: Option<PublicId>,
    pub(super) pending: Option<PublicId>,
    pub(super) origin: Option<ReadOrigin>,
    pub(super) decision: Option<Decision>,
    pub(super) reason: Option<DiagnosticReason>,
    pub(super) prior_eligibility: Option<Eligibility>,
    pub(super) new_eligibility: Option<Eligibility>,
    pub(super) absolute: Option<u64>,
    pub(super) base: Option<u64>,
    pub(super) staged: Option<u64>,
    pub(super) after: Option<u64>,
    pub(super) through: Option<u64>,
    pub(super) pre: Option<u64>,
    pub(super) post: Option<u64>,
    pub(super) fence: Option<u64>,
    pub(super) baseline_pre: Option<u64>,
    pub(super) baseline_post: Option<u64>,
    pub(super) edge_total: Option<u64>,
    pub(super) observation_ref: Option<Reference>,
    pub(super) transition_ref: Option<Reference>,
    pub(super) checkpoint: Option<u64>,
    pub(super) sequence: Option<u64>,
    pub(super) context_unavailable: bool,
    pub(super) history_complete: bool,
}
pub(super) fn project<'a>(
    record: &DiagnosticRecord,
    indexes: &ExportIndexes,
    ordinary: &Ring,
    exceptional: &Ring,
    application: &'a Label,
    module: &'a Label,
) -> DiagnosticLine<'a> {
    let pair = record.pair.and_then(|key| indexes.pair(key));
    let observation_ref = reference(record.observation_ref, record.seq, ordinary, exceptional);
    let transition_ref = reference(record.transition_ref, record.seq, ordinary, exceptional);
    let context_unavailable = record.context_unavailable
        || pair.is_none()
            && (record.read.is_some() || record.epoch.is_some() || record.pending.is_some())
        || observation_ref
            .as_ref()
            .is_some_and(|reference| reference.status != "retained")
        || transition_ref
            .as_ref()
            .is_some_and(|reference| reference.status != "retained");
    DiagnosticLine {
        schema: SCHEMA,
        seq: record.seq,
        kind: record.kind,
        application: application.as_str(),
        application_truncated: application.truncated,
        pid: record.pid,
        incarnation: record.incarnation,
        caller: record.caller.map(|value| PublicId { prefix: "c", value }),
        module: module.as_str(),
        module_truncated: module.truncated,
        module_id: record.module.map(|value| PublicId { prefix: "m", value }),
        pair: pair.map(|value| PublicId { prefix: "p", value }),
        read: ExportIndexes::scoped(&indexes.reads, pair, record.read, "r"),
        epoch: ExportIndexes::scoped(&indexes.epochs, pair, record.epoch, "e"),
        pending: ExportIndexes::scoped(&indexes.pending, pair, record.pending, "h"),
        origin: record.origin,
        decision: record.decision,
        reason: record.reason,
        prior_eligibility: record.prior_eligibility,
        new_eligibility: record.new_eligibility,
        absolute: record.absolute,
        base: record.base,
        staged: record.staged,
        after: record.after,
        through: record.through,
        pre: record.pre,
        post: record.post,
        fence: record.fence,
        baseline_pre: record.baseline_pre,
        baseline_post: record.baseline_post,
        edge_total: record.edge_total,
        observation_ref,
        transition_ref,
        checkpoint: record.checkpoint,
        sequence: record.sequence,
        context_unavailable,
        history_complete: !context_unavailable,
    }
}

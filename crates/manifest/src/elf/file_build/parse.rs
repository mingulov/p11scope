//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Transitions over complete, paid byte ranges. Format-path
//! declines are explicit. A read refusal never reaches this layer.

use super::{Complete, Fault, FileBuild, Goal, Names, Part, Phase, Site, Tables};
use crate::elf::{ElfSnapshot, ExportWalk};
use crate::elf_rawscan::{raw_scan_facts_from_bytes_with_names, raw_scan_facts_from_ranged};
use crate::elf_tables::{
    dyn_span_sizes, parse_raw_scan_shdrs, raw_scan_spans_within, raw_scan_spans_within_prefix,
    section0_location,
};
use crate::ranged::{self, RangedElf, RangedProof, requests};
use sha2::Digest as _;

impl FileBuild {
    pub(super) fn consume(&mut self, phase: Phase, data: Vec<u8>) -> Result<(), Fault> {
        match phase {
            Phase::Header => {
                let class = requests::classify(&data)?;
                let (off, size) = section0_location(&data).unwrap_or_default();
                self.need(
                    Phase::SectionZero(class, data),
                    Site::SectionZero,
                    off,
                    size as u64,
                )?;
            }
            Phase::SectionZero(class, head) => {
                let header = class.header(&head, (!data.is_empty()).then_some(data.as_slice()))?;
                self.tables(header.bounds);
                let (off, size) = header.sections.unwrap_or_default();
                self.need(Phase::Sections(header), Site::Sections, off, size as u64)?;
            }
            Phase::Sections(header) => {
                let mut bounds = header.bounds;
                let layout = header.class.layout;
                (
                    bounds.dynsym_bytes,
                    bounds.dynstr_bytes,
                    bounds.dynamic_bytes,
                ) = dyn_span_sizes(&data, layout, bounds.section_entries, self.length);
                if let Some(reason) = bounds.span_refusal(self.window) {
                    return Err(Fault::Format(reason));
                }
                // Span sizing contributes only the logical delta.
                self.debit.table_bytes = bounds.table_bytes() - header.bounds.table_bytes();
                if self.length > self.retention {
                    let shdrs = parse_raw_scan_shdrs(&data, layout.shdr, &layout)
                        .ok_or(Fault::Retention)?;
                    if !raw_scan_spans_within(&shdrs, self.retention) {
                        return Err(Fault::Retention);
                    }
                }
                let sections = header.parse_table(&data)?;
                self.names = Names::collect(header, &sections, self.length)?;
                self.need(
                    Phase::Programs(header, sections),
                    Site::Programs,
                    header.phoff,
                    bounds.program_table_bytes,
                )?;
            }
            Phase::Programs(header, sections) => {
                let programs = header.programs(&data, self.length)?;
                self.headers.programs = data;
                self.next_table(Box::new(Tables::new(header, programs, sections)))?;
            }
            Phase::Payload(mut tables, span) => {
                tables.push(span, data);
                self.next_table(tables)?;
            }
            Phase::Hash(ranged, offset) => self.ranged(*ranged, offset, &data)?,
            Phase::Whole => {
                if data.len() as u64 != self.length {
                    return Err(Fault::Retention);
                }
                let bounds = crate::elf_snapshot::gate_table_bounds(&data)?;
                self.tables(bounds);
                self.phase = if self.goal == Goal::Inspect {
                    Phase::ParsePin(data)
                } else {
                    Phase::ParseSnapshot(data)
                };
            }
            Phase::ParseSnapshot(data) => {
                let bytes = &data;
                let class = requests::classify(bytes)?;
                let zero = section0_location(bytes)
                    .and_then(|(at, len)| bytes.get(at as usize..)?.get(..len));
                let header = class.header(bytes, zero)?;
                let (at, len) = header.sections.unwrap_or_default();
                let table = bytes
                    .get(at as usize..)
                    .and_then(|tail| tail.get(..len))
                    .ok_or(Fault::Name)?;
                self.headers.sections = header.parse_table(table)?;
                if header.bounds.program_table_bytes != 0 {
                    self.headers.programs = bytes
                        .get(header.phoff as usize..)
                        .and_then(|tail| tail.get(..header.bounds.program_table_bytes as usize))
                        .ok_or(Fault::Range(Site::Programs))?
                        .to_vec();
                }
                Names::collect(header, &self.headers.sections, self.length)?
                    .validate(bytes, false)?;
                let snapshot = ElfSnapshot::from_data(data)?;
                let facts = snapshot.raw_scan_facts(&self.wanted, &mut self.meter)?;
                self.screen(facts, Some(snapshot));
            }
            Phase::ParsePin(data) => {
                let hash = self.hash.take().ok_or(Fault::LostInput)?;
                if self.digest_bytes != self.length || data.len() as u64 != self.digest_bytes {
                    return Err(Fault::LostInput);
                }
                let inspection =
                    crate::identity::inspect_settled(&data, hash.finalize().into(), &self.wanted)?;
                self.finish(Ok(Complete::Inspected(inspection)));
            }
            Phase::Prefix => {
                if (data.len() as u64) < self.length && !raw_scan_spans_within_prefix(&data) {
                    return Err(Fault::Retention);
                }
                self.next_name(data)?;
            }
            Phase::Name(prefix) => {
                self.names.supply(&data)?;
                self.next_name(prefix)?;
            }
            Phase::Finish(_) | Phase::Done => return Err(Fault::LostInput),
        }
        Ok(())
    }

    fn next_table(&mut self, mut tables: Box<Tables>) -> Result<(), Fault> {
        while let Some((part, span)) = tables.next()? {
            if part == Part::Names && span.size > span.cap {
                // A truncated name table already rules out a ranged
                // answer. Only a paid prefix + name windows can help.
                tables.push(span, Vec::new());
                continue;
            }
            return self.need(
                Phase::Payload(tables, span),
                Site::Payload(part),
                span.offset,
                span.size.min(span.cap),
            );
        }
        let ranged = tables.finish()?;
        // A span the mirror cannot represent is a format decline
        // before any attempted proof. Once attempted, a failed proof
        // is terminal even when some other table is also truncated.
        if [
            ranged.dynsym_table,
            ranged.dynstr_table,
            ranged.dynamic_table,
        ]
        .contains(&ranged::RangedTable::Truncated)
        {
            return self.fallback(ranged);
        }
        let staged = if self.wanted.is_empty() {
            None
        } else {
            crate::ranged_walk::staged_hash(&ranged)
        };
        let (offset, size) = staged.map_or((0, 0), |staged| staged.span);
        // One selected hash span, not every hash alias. An over-cap
        // section cannot use the staged range representation.
        if size > ranged::RANGED_SYMBOL_SPAN_BYTES {
            return self.fallback(ranged);
        }
        // An impossible section claim faults before any attempt.
        // Otherwise hash bytes are read only when the file headers
        // match: a mismatch reads nothing and the proof refuses.
        if size != 0 && offset.checked_add(size).is_none_or(|end| end > self.length) {
            return Err(Fault::Range(Site::Hash));
        }
        let size = if staged.is_some_and(|staged| staged.read) {
            size
        } else {
            0
        };
        self.need(
            Phase::Hash(Box::new(ranged), offset),
            Site::Hash,
            offset,
            size,
        )
    }

    fn ranged(&mut self, ranged: RangedElf, base: u64, bytes: &[u8]) -> Result<(), Fault> {
        let proof = if self.wanted.is_empty() {
            RangedProof {
                ranged,
                walk: ExportWalk::default(),
                agree: true,
                resolved: true,
            }
        } else {
            let proof = ranged::prove_tables(
                ranged,
                &self.wanted,
                &|at, size| {
                    let offset = usize::try_from(at.checked_sub(base)?).ok()?;
                    Some(bytes.get(offset..)?.get(..size)?.to_vec())
                },
                &mut self.meter,
            );
            // A negative proof is final, even for an incomplete
            // mirror. Only a format decline permits a second parser.
            if self.meter.exhausted()
                || !ranged::ranged_exports_authoritative(
                    &proof.ranged,
                    proof.agree,
                    proof.walk.witness_fault,
                    proof.walk.uncovered,
                )
                || !proof.resolved
            {
                return Err(Fault::Hash);
            }
            proof
        };
        if !ranged::ranged_complete_for_raw_scan(&proof.ranged) {
            return self.fallback(proof.ranged);
        }
        self.names.validate(&proof.ranged.shstrtab, true)?;
        let facts = raw_scan_facts_from_ranged(&proof, &self.wanted)?;
        self.headers.sections = proof.ranged.sections;
        self.screen(facts, None);
        Ok(())
    }

    fn fallback(&mut self, ranged: RangedElf) -> Result<(), Fault> {
        self.headers.sections = ranged.sections;
        self.need(
            Phase::Prefix,
            Site::Fallback,
            0,
            self.length.min(self.retention),
        )
    }

    fn next_name(&mut self, prefix: Vec<u8>) -> Result<(), Fault> {
        if let Some((offset, size)) = self.names.next(&prefix)? {
            return self.need(Phase::Name(prefix), Site::Name, offset, size);
        }
        let facts = self.names.with_reader(|names| {
            raw_scan_facts_from_bytes_with_names(
                &prefix,
                &self.wanted,
                Some(names),
                &mut self.meter,
            )
        })?;
        self.screen(facts, None);
        Ok(())
    }
}

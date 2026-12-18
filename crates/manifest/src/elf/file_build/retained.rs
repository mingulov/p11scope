//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Charge inline storage once, plus every owned allocation by
//! capacity. References in the request name list point to static data.

use super::{Complete, Fault, FileBuild, Headers, Phase, RangedElf};

fn allocated<T>(v: &Vec<T>) -> usize {
    v.capacity() * size_of::<T>()
}

fn symbols(v: &Vec<(String, u64)>) -> usize {
    allocated(v) + v.iter().map(|(name, _)| name.capacity()).sum::<usize>()
}

impl Headers {
    fn heap(&self) -> usize {
        self.programs.capacity() + allocated(&self.sections)
    }
}

fn ranged_bytes(r: &RangedElf) -> usize {
    size_of::<RangedElf>()
        + allocated(&r.loads)
        + allocated(&r.sections)
        + allocated(&r.executable_ranges)
        + r.dynamic_bytes.capacity()
        + r.dynsym.capacity()
        + r.dynstr.capacity()
        + r.symtab.capacity()
        + r.symtab_strtab.capacity()
        + r.interp.capacity()
        + r.shstrtab.capacity()
}

impl Complete {
    pub fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Screen(screen) => {
                    let facts = &screen.facts;
                    screen.headers.heap()
                        + symbols(&facts.exports)
                        + symbols(&facts.definition_exports)
                        + allocated(&facts.excluded_anchor_ranges)
                        + screen.snapshot.as_ref().map_or(0, |snapshot| {
                            snapshot.data.capacity() + allocated(&snapshot.executable_ranges)
                        })
                }
                Self::Inspected(object) => {
                    let id = &object.identity;
                    id.value.as_ref().map_or(0, String::capacity)
                        + id.sha256.as_ref().map_or(0, String::capacity)
                        + id.note.as_ref().map_or(0, String::capacity)
                        + allocated(&object.executable_ranges)
                        + symbols(&object.exports)
                        + symbols(&object.definition_exports)
                        + allocated(&object.function_starts)
                }
            }
    }
}

impl FileBuild {
    pub fn retained_bytes(&self) -> usize {
        let phase = match &self.phase {
            Phase::SectionZero(_, head) => head.capacity(),
            Phase::Programs(_, sections) => allocated(sections),
            Phase::Payload(tables, _) => size_of_val(tables.as_ref()) + tables.retained_bytes(),
            Phase::Hash(ranged, _) => ranged_bytes(ranged),
            Phase::ParseSnapshot(data) | Phase::ParsePin(data) | Phase::Name(data) => {
                data.capacity()
            }
            Phase::Finish(result) => {
                size_of_val(result.as_ref())
                    + match result.as_ref() {
                        Ok(value) => value.retained_bytes() - size_of::<Complete>(),
                        Err(Fault::Format(message)) => message.capacity(),
                        Err(_) => 0,
                    }
            }
            Phase::Header | Phase::Sections(_) | Phase::Whole | Phase::Prefix | Phase::Done => 0,
        };
        size_of::<Self>()
            + allocated(&self.wanted)
            + self.piece.data.capacity()
            + self.names.retained_bytes()
            + self.headers.heap()
            + phase
    }
}

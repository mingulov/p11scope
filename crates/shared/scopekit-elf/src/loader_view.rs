//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one loader view: where the dynamic loader reads a file's bytes.
//! Every dynamic-section, string-table, hash, symbol and function-start
//! read that stands for loader memory maps its virtual address to a file
//! offset here and nowhere else, so the `DT_NEEDED` walk, the export
//! proof and the contiguous, scattered and ranged paths cannot diverge.

/// One `PT_LOAD` as the loader maps it: `filesz` file bytes from
/// `offset` at `vaddr`, zero-filled to `memsz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub executable: bool,
}

impl LoadSegment {
    /// The file-backed memory `[vaddr, vaddr + min(filesz, memsz))`:
    /// past it the loader reads zero fill (or nothing), never the
    /// file's bytes.
    fn file_backed_end(&self) -> Option<u64> {
        self.vaddr.checked_add(self.filesz.min(self.memsz))
    }
}

/// The loader's view of one file's `PT_LOAD` segments. Only a plain
/// layout translates: no load's memory range wraps, every load's
/// address and offset agree modulo the page, no two loads'
/// page-rounded memory ranges overlap (the loader maps whole pages, so
/// two loads sharing a page are an overlap even when their exact
/// ranges only touch), and the file has at most one `PT_DYNAMIC`
/// (glibc keeps the last, other readers the first: see
/// [`Self::dynamic_segments`]). Linkers never emit these shapes; the
/// loader maps segments in program order without rejecting them, so
/// under them the bytes the loader reads are not the bytes at a
/// segment's `p_offset` — every translation doubts instead of
/// modelling which mapping wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaderView {
    loads: Vec<LoadSegment>,
    plain: bool,
}

impl LoaderView {
    pub fn new(loads: Vec<LoadSegment>) -> Self {
        let plain = plain_layout(&loads);
        Self { loads, plain }
    }

    /// The file's `PT_DYNAMIC` count: more than one makes the layout
    /// not plain, so no reader picks a dynamic array the loader may not
    /// use. Every view of a file with program headers states it.
    #[must_use]
    pub fn dynamic_segments(mut self, count: usize) -> Self {
        if count > 1 {
            self.plain = false;
        }
        self
    }

    /// Whether the layout is plain (see [`LoaderView`]): every
    /// translation doubts otherwise, and a consumer that reads the
    /// mapping without translating (anchor ranges) doubts with it.
    pub fn is_plain(&self) -> bool {
        self.plain
    }

    /// The view of a parsed object's `PT_LOAD` segments (`object`
    /// lists exactly those as its segments).
    pub(crate) fn of_object(object: &object::File<'_>) -> Self {
        use object::read::elf::ProgramHeader as _;
        use object::{Object as _, ObjectSegment as _};
        macro_rules! dynamics {
            ($elf:expr) => {{
                let elf = $elf;
                let endian = elf.endian();
                elf.elf_program_headers()
                    .iter()
                    .filter(|header| header.p_type(endian) == object::elf::PT_DYNAMIC)
                    .count()
            }};
        }
        let dynamics = match object {
            object::File::Elf32(elf) => dynamics!(elf),
            object::File::Elf64(elf) => dynamics!(elf),
            _ => 0,
        };
        Self::new(
            object
                .segments()
                .map(|segment| {
                    let (offset, filesz) = segment.file_range();
                    LoadSegment {
                        vaddr: segment.address(),
                        offset,
                        filesz,
                        memsz: segment.size(),
                        executable: segment.permissions().executable(),
                    }
                })
                .collect(),
        )
        .dynamic_segments(dynamics)
    }

    /// The load holding `[addr, addr + len)` (one byte when `len` is
    /// zero) in its file-backed memory, with the extent's file offset
    /// `p_offset + (addr - p_vaddr)`. `None` when the layout is not
    /// plain, no load holds the start, or the extent crosses the
    /// holding load's file-backed edge into anything but an exactly
    /// contiguous neighbour. A neighbour that starts where the
    /// holding load's file-backed memory ends, at the next file
    /// offset, continues the same bytes in the same order, so the
    /// extent still reads one file range, exactly as the loader sees
    /// it (post-link layouts split `DT_STRTAB` across such a seam);
    /// a gap, an overlap, a skewed offset, or a zero-fill seam has no
    /// continuer and doubts. Returns the load holding the start.
    pub fn segment(&self, addr: u64, len: u64) -> Option<(LoadSegment, u64)> {
        if !self.plain {
            return None;
        }
        let end = addr.checked_add(len.max(1))?;
        let first = self.loads.iter().find_map(|load| {
            let relative = addr.checked_sub(load.vaddr)?;
            if addr >= load.file_backed_end()? {
                return None;
            }
            Some((*load, load.offset.checked_add(relative)?))
        })?;
        // Bridge the extent past the holding load's edge only over an
        // exactly contiguous neighbour: the next load starts where
        // this one's file-backed memory ends, at the next file
        // offset. The continuer may carry `memsz != filesz` in either
        // direction (a memory-short or zero-fill tail is still plain),
        // so the step spends `min(filesz, memsz)`: only file-backed
        // memory continues the extent. A zero-length load matches the
        // seam equality but carries no bytes, so the find skips it and
        // the carrier never depends on table order. Each step then
        // advances past a distinct load past the holder, so `len - 1`
        // steps always suffice; the tail check refuses an extent still
        // past the last edge.
        let mut edge = first.0.file_backed_end()?;
        let mut file_at_edge = first
            .0
            .offset
            .checked_add(edge.checked_sub(first.0.vaddr)?)?;
        for _ in 0..self.loads.len().saturating_sub(1) {
            if end <= edge {
                break;
            }
            let next = self.loads.iter().find(|load| {
                load.vaddr == edge && load.offset == file_at_edge && load.filesz.min(load.memsz) > 0
            })?;
            let step = next.filesz.min(next.memsz);
            edge = edge.checked_add(step)?;
            file_at_edge = file_at_edge.checked_add(step)?;
        }
        if end > edge {
            return None;
        }
        Some(first)
    }

    /// The file offset of `[addr, addr + len)` as the loader reads it
    /// (see [`Self::segment`]).
    pub fn file_offset(&self, addr: u64, len: u64) -> Option<u64> {
        self.segment(addr, len).map(|(_, offset)| offset)
    }

    /// [`Self::file_offset`] of one byte inside a `PF_X` load: a
    /// function-entry proof never resolves through a data segment.
    pub fn executable_file_offset(&self, addr: u64) -> Option<u64> {
        self.segment(addr, 1)
            .filter(|(load, _)| load.executable)
            .map(|(_, offset)| offset)
    }

    /// Whether the `PT_DYNAMIC` array the loader reads at `vaddr`
    /// (`filesz` bytes) is exactly the bytes at `offset`: the whole
    /// extent must translate to that offset (bridging exactly
    /// contiguous loads like every other extent).
    pub fn dynamic_segment_agrees(&self, vaddr: u64, offset: u64, filesz: u64) -> bool {
        self.file_offset(vaddr, filesz) == Some(offset)
    }
}

/// The loader's mapping granule (x86-64 pages): each load is mapped
/// from `floor(vaddr)` to `ceil(vaddr + max(filesz, memsz))`.
const LOADER_PAGE: u64 = 4096;

/// No load's memory range `[vaddr, vaddr + max(filesz, memsz))` or
/// file range `[offset, offset + filesz)` overflows, every load's
/// `vaddr` and `offset` agree modulo the page, and no two page-rounded
/// memory ranges overlap.
fn plain_layout(loads: &[LoadSegment]) -> bool {
    let mut ranges = Vec::with_capacity(loads.len());
    for load in loads {
        let Some(end) = load.vaddr.checked_add(load.filesz.max(load.memsz)) else {
            return false;
        };
        if load.offset.checked_add(load.filesz).is_none() {
            return false;
        }
        if load.vaddr.wrapping_sub(load.offset) % LOADER_PAGE != 0 {
            return false;
        }
        let Some(page_end) = end.checked_next_multiple_of(LOADER_PAGE) else {
            return false;
        };
        ranges.push((load.vaddr - load.vaddr % LOADER_PAGE, page_end));
    }
    ranges.sort_unstable();
    ranges.windows(2).all(|pair| pair[1].0 >= pair[0].1)
}

#[cfg(test)]
#[path = "loader_view_tests.rs"]
mod tests;

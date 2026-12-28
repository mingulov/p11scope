//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The search for tables, and for the interfaces that name them, in a run of
//! words.

use crate::shape::{FIELDS_3_0, MOST_FIELDS, OLD_FIELDS, table_shape};
use crate::table::{FoundBy, Stopped, Table, TableSource, Work, fields_of, table_at};
use pkcs11_module::{LinuxLayout, read_word_le, table_bytes};
use std::collections::BTreeMap;

/// Words between two questions whether to go on, and the most empty ones that
/// are passed in one step.
const STRIDE: usize = 4096;

/// How a search went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    /// Words that need no second look. The one where the search stopped is not
    /// among them.
    pub words: u64,
    /// Whether that was all.
    pub finished: bool,
    pub stopped: Option<Stopped>,
}

/// A table found, with where it starts and how long it is, in bytes.
struct Found<T> {
    start: usize,
    length: usize,
    /// Every field fits; not only some names do.
    proven: bool,
    kept: T,
}

impl<T> Found<T> {
    fn meets(&self, start: usize, length: usize) -> bool {
        start < self.start.saturating_add(self.length) && self.start < start.saturating_add(length)
    }

    /// Whether a table that is known by names only, at `start`, adds nothing to
    /// this one. The same order as in [`without_overlaps`]. A library whose
    /// functions have several names would otherwise give dozens of them.
    fn covers(&self, start: usize, length: usize) -> bool {
        start != self.start
            && self.meets(start, length)
            && (self.proven
                || self.length > length
                || (self.length == length && self.start < start))
    }
}

/// All tables in `bytes`, which stand at the address `base`, in order. The
/// first `from` bytes were searched before; only a table that a name shows now
/// can still start there.
///
/// A table is found by its version and fields, or by a function that the
/// library exports and that stands where a table has the function of that name.
pub fn sweep_tables<S: TableSource>(
    layout: LinuxLayout,
    bytes: &[u8],
    base: u64,
    from: usize,
    source: &mut S,
) -> (Vec<S::Kept>, Swept) {
    let mut sweep = Sweep {
        layout,
        bytes,
        base,
        from,
        found: Vec::new(),
        fields_at: BTreeMap::new(),
    };
    let swept = walk(
        layout,
        bytes,
        from,
        0,
        layout.word_bytes(),
        source,
        |at, source| sweep.look_at(at, source).map_err(Some),
    );
    let kept = without_overlaps(sweep.found);
    (kept.into_iter().map(|found| found.kept).collect(), swept)
}

/// Calls `look` for every word position from `from` on that `size` bytes
/// follow, but passes over those whose word at `anchor` is zero: no table and
/// no interface starts there, and the data of a library is mostly zeros. `Err`
/// ends the walk at this position.
fn walk<W: Work>(
    layout: LinuxLayout,
    bytes: &[u8],
    from: usize,
    anchor: usize,
    size: usize,
    work: &mut W,
    mut look: impl FnMut(usize, &mut W) -> Result<(), Option<Stopped>>,
) -> Swept {
    let width = layout.word_bytes();
    let mut at = from;
    let mut words = 0;
    let mut stopped = None;
    let mut finished = true;
    while at + size <= bytes.len() {
        if (at / width).is_multiple_of(STRIDE) && !work.go_on() {
            stopped = Some(Stopped::Walking);
            break;
        }
        let empty =
            |place: usize| read_word_le(bytes, layout, place + anchor).is_ok_and(|word| word == 0);
        let run = (0..STRIDE)
            .take_while(|step| empty(at + step * width))
            .count();
        // Empty words cost as much as others: a file can hold any number.
        if !work.spend(run.max(1) as u64) {
            stopped = Some(Stopped::Walking);
            break;
        }
        if run == 0
            && let Err(why) = look(at, work)
        {
            stopped = why;
            finished = false;
            break;
        }
        at += run.max(1) * width;
        words += run.max(1) as u64;
    }
    Swept {
        words,
        finished: finished && stopped.is_none(),
        stopped,
    }
}

struct Sweep<'a, T> {
    layout: LinuxLayout,
    bytes: &'a [u8],
    base: u64,
    from: usize,
    found: Vec<Found<T>>,
    /// How many fields were read of the table at each start.
    fields_at: BTreeMap<usize, usize>,
}

impl<T> Sweep<'_, T> {
    fn look_at<S: TableSource<Kept = T>>(
        &mut self,
        start: usize,
        source: &mut S,
    ) -> Result<(), Stopped> {
        let (layout, bytes) = (self.layout, self.bytes);
        let Some(at) = self.base.checked_add(start as u64) else {
            return Ok(());
        };
        let Ok(value) = read_word_le(bytes, layout, start) else {
            return Ok(());
        };
        if table_shape(value).is_some()
            && !source.is_address(at)
            && source.can_be_table(at)
            && let Some(table) = table_at(layout, &bytes[start..], at, FoundBy::Search, source)?
        {
            self.keep(start, at, table, source)?;
        }
        let names = source.own_names(at, value);
        if !names.is_empty() && source.can_be_table(at) {
            for number in names {
                if !source.spend(1) {
                    return Err(Stopped::Walking);
                }
                self.look_around(start, number, source)?;
            }
        }
        Ok(())
    }

    fn keep<S: TableSource<Kept = T>>(
        &mut self,
        start: usize,
        at: u64,
        table: Table<S::Place>,
        source: &mut S,
    ) -> Result<(), Stopped> {
        let fields = table.fields.len();
        let proven = !table.by_names_only;
        let kept = source.keep(at, table)?;
        self.fields_at.insert(start, fields);
        self.found.push(Found {
            start,
            length: table_bytes(self.layout, fields).unwrap_or(0),
            proven,
            kept,
        });
        Ok(())
    }

    /// The word at `place` is the address of the library's own function
    /// `number`: reads the table that has it as its field of that number.
    fn look_around<S: TableSource<Kept = T>>(
        &mut self,
        place: usize,
        number: usize,
        source: &mut S,
    ) -> Result<(), Stopped> {
        let (layout, bytes) = (self.layout, self.bytes);
        let width = layout.word_bytes();
        let Some(start) = place.checked_sub(width * (number + 1)) else {
            return Ok(());
        };
        // An earlier search has looked at what starts longer ago.
        let longest = table_bytes(layout, MOST_FIELDS).unwrap_or(0);
        if self.from.saturating_sub(start) > longest {
            return Ok(());
        }
        if (self.fields_at.get(&start)).is_some_and(|fields| *fields > number) {
            return Ok(());
        }
        // A field behind the old part needs a name of its own. The version
        // alone never makes functions of the data that follows a table.
        let most = match number {
            0..OLD_FIELDS => OLD_FIELDS,
            OLD_FIELDS..FIELDS_3_0 => FIELDS_3_0,
            _ => MOST_FIELDS,
        };
        let count = ((bytes.len() - start - width) / width).min(most);
        let Ok(length) = table_bytes(layout, count) else {
            return Ok(());
        };
        if self.found.iter().any(|found| found.covers(start, length)) {
            return Ok(());
        }
        let Some(at) = self.base.checked_add(start as u64) else {
            return Ok(());
        };
        let word = |index| read_word_le(bytes, layout, start + index * width);
        let Ok(header) = word(0) else {
            return Ok(());
        };
        let Ok(words) = (1..=count).map(word).collect::<Result<Vec<_>, _>>() else {
            return Ok(());
        };
        let [major, minor, ..] = header.to_le_bytes();
        let table = Table {
            version: (major, minor),
            fields: fields_of(&words, at, source)?,
            complete: false,
            longer_ruled_out: false,
            by_names_only: true,
        };
        self.keep(start, at, table, source)
    }
}

/// Of tables that lie over each other the best one stays: a proven one before
/// one that is known by names only, then the longest, then the first. Two at
/// the same start both stay, because the one known by names can be longer.
fn without_overlaps<T>(mut found: Vec<Found<T>>) -> Vec<Found<T>> {
    found.sort_by_key(|it| (!it.proven, std::cmp::Reverse(it.length), it.start));
    let mut kept: Vec<Found<T>> = Vec::new();
    for table in found {
        let other = |it: &Found<T>| it.start != table.start && it.meets(table.start, table.length);
        if !kept.iter().any(other) {
            kept.push(table);
        }
    }
    kept.sort_by_key(|it| it.start);
    kept
}

/// The longest interface name that is read.
pub const INTERFACE_NAME_BYTES: usize = 64;

/// The name of the interfaces whose tables have the functions of the standard.
pub const STANDARD_INTERFACE_NAME: &[u8] = b"PKCS 11";

/// The three words of an interface: a name, the address of a table, flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    /// Where these words stand.
    pub at: u64,
    pub name: u64,
    pub table: u64,
    pub flags: u64,
}

/// What the caller did with an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Looked {
    Done,
    /// It could not be kept, so the search is not finished, but goes on.
    Refused,
    /// The search ends here, and a later one starts with this word.
    Stop,
}

/// Calls `each` for every three words in `bytes` that can be an interface. Only
/// the caller knows whether a table stands at the address in them.
pub fn sweep_interfaces<W: Work>(
    layout: LinuxLayout,
    bytes: &[u8],
    base: u64,
    from: usize,
    work: &mut W,
    mut each: impl FnMut(&mut W, Interface) -> Looked,
) -> Swept {
    let interface = layout.interface();
    let mut refused = false;
    let mut swept = walk(
        layout,
        bytes,
        from,
        interface.function_list_offset,
        interface.stride,
        work,
        |place, work| {
            let word = |offset: usize| read_word_le(bytes, layout, place + offset);
            let (Ok(name), Ok(table), Ok(flags)) = (
                word(interface.name_offset),
                word(interface.function_list_offset),
                word(interface.flags_offset),
            ) else {
                return Ok(());
            };
            let interface = Interface {
                at: base.wrapping_add(place as u64),
                name,
                table,
                flags,
            };
            match each(work, interface) {
                Looked::Done => Ok(()),
                Looked::Refused => {
                    refused = true;
                    Ok(())
                }
                Looked::Stop => Err(None),
            }
        },
    );
    swept.finished &= !refused;
    swept
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The order in which tables are found must not matter: the answer is the
    /// one that [`without_overlaps`] gives at the end.
    #[test]
    fn a_table_covers_what_would_not_stay_beside_it() {
        let found = |start, length| Found {
            start,
            length,
            proven: false,
            kept: (),
        };
        // Of two that are equally long the first stays.
        assert!(!found(100, 64).covers(90, 64));
        assert!(found(90, 64).covers(100, 64));
        assert!(found(100, 72).covers(90, 64));
        assert!(!found(90, 64).covers(100, 72));
        // One at the same start, or beside it, is another matter.
        assert!(!found(100, 72).covers(100, 64));
        assert!(!found(100, 64).covers(164, 64));
    }
}

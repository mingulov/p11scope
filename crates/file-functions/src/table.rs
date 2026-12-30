//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one rule for what counts as a function table. Where the words come from,
//! and what an address leads to, is the caller's: the memory of a process, a
//! file, or something made up by a test.

use crate::shape::{FIELDS_3_0, OLD_FIELDS, table_shape};
use pkcs11_module::{LinuxLayout, read_function_pointer, read_word_le, table_bytes};

/// What one field of a possible table leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field<P> {
    /// The table does not have the function.
    Empty,
    /// A function at this place.
    Here(P),
    /// A function of another library. The names the file gives for where
    /// it may be (`DT_NEEDED` sonames); empty when nothing tells.
    InAnotherLibrary(Vec<String>),
    /// Something that cannot be a function.
    NotCode,
    /// Perhaps a function, but not one that can be found again in a file.
    NotKnown,
}

/// The reading was stopped by its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// While the words were walked.
    Walking,
    /// While a table was read or kept.
    InTable,
}

/// The caller pays for the work, and can end it.
pub trait Work {
    /// Pays for looking at `words` words. `false` ends the reading.
    fn spend(&mut self, words: u64) -> bool;
    /// Asked at every 4096th word. `false` ends the reading.
    fn go_on(&mut self) -> bool;
}

/// Where tables are read from.
pub trait TableSource: Work {
    type Place;
    /// What the caller makes of a table.
    type Kept;
    /// What the word `value` leads to, as the field with this number of a
    /// possible table at the address `table`.
    fn field(&mut self, table: u64, number: usize, value: u64) -> Field<Self::Place>;
    /// The numbers of the functions whose names the library itself gives to the
    /// address `value`, which stands at `at`.
    fn own_names(&self, at: u64, value: u64) -> Vec<usize>;
    /// Whether the word at `at` can belong to a table. Those of the file's own
    /// headers cannot.
    fn can_be_table(&self, at: u64) -> bool;
    /// Whether the word at `at` is an address, so that it is no version
    /// whatever number it is.
    fn is_address(&self, at: u64) -> bool;
    fn keep(&mut self, at: u64, table: Table<Self::Place>) -> Result<Self::Kept, Stopped>;
}

/// The fields of one table, in the order of the standard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table<P> {
    pub version: (u8, u8),
    pub fields: Vec<Field<P>>,
    /// Every field that the version stands for was read and fits.
    pub complete: bool,
    /// The table calls itself 3.x, but what follows its old part cannot belong
    /// to it.
    pub longer_ruled_out: bool,
    /// Known only by functions that the library names itself. Its version and
    /// its other fields can be anything.
    pub by_names_only: bool,
}

/// How much must fit before a 3.x version over an old table is believed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundBy {
    /// The library gave out the address, so one function is enough.
    Address,
    /// Only the word looks like a version, so there must be two.
    Search,
}

/// The table at the start of `bytes`, which stands at the address `at`.
///
/// Every field must be empty or lead to a function, and one at least must be a
/// function with a known place. Only a table that calls itself 3.x is allowed
/// to go wrong behind its old part: it is that part then.
pub fn table_at<S: TableSource>(
    layout: LinuxLayout,
    bytes: &[u8],
    at: u64,
    found_by: FoundBy,
    source: &mut S,
) -> Result<Option<Table<S::Place>>, Stopped> {
    let shape = read_word_le(bytes, layout, 0).ok().and_then(table_shape);
    let Some(shape) = shape else {
        return Ok(None);
    };
    let there = |fields| table_bytes(layout, fields).is_ok_and(|length| length <= bytes.len());
    let whole = there(shape.fields);
    if !whole && !(shape.version.0 == 3 && there(OLD_FIELDS)) {
        return Ok(None);
    }
    // A list whose end is not there keeps its old part. A word that is there and
    // is no function still tells that the list ends before it.
    let count = if whole {
        shape.fields
    } else {
        let more = (OLD_FIELDS..shape.fields).take_while(|fields| there(*fields));
        more.last().unwrap_or(OLD_FIELDS)
    };
    let mut fields = Vec::with_capacity(count);
    let mut functions = 0;
    let mut wrong = None;
    for number in 0..count {
        if !source.spend(1) {
            return Err(Stopped::InTable);
        }
        let Ok(value) = read_function_pointer(bytes, layout, number) else {
            return Ok(None);
        };
        let field = source.field(at, number, value);
        let in_old_part = number < OLD_FIELDS;
        match field {
            Field::Here(_) | Field::InAnotherLibrary(_) if in_old_part => functions += 1,
            Field::Here(_) | Field::Empty | Field::InAnotherLibrary(_) => {}
            Field::NotCode | Field::NotKnown => {
                let enough = match found_by {
                    FoundBy::Address => functions > 0,
                    FoundBy::Search => functions > 1,
                };
                if in_old_part || shape.version.0 != 3 || !enough {
                    return Ok(None);
                }
                wrong = Some((number, matches!(field, Field::NotCode)));
                break;
            }
        }
        fields.push(field);
    }
    if wrong.is_some() || !whole {
        fields.truncate(OLD_FIELDS);
    }
    // A relocated function pointer proves the table like one in the file:
    // a table that leads wholly into another library is still a table.
    if !fields
        .iter()
        .any(|field| matches!(field, Field::Here(_) | Field::InAnotherLibrary(_)))
    {
        return Ok(None);
    }
    Ok(Some(Table {
        version: shape.version,
        complete: whole && wrong.is_none() && shape.complete,
        // Behind the 92nd field a 3.0 table is still possible.
        longer_ruled_out: wrong.is_some_and(|(number, not_code)| not_code && number < FIELDS_3_0),
        by_names_only: false,
        fields,
    }))
}

/// What the words `words` lead to, as the fields of the table at `at`. Nothing
/// is refused: the caller knows from elsewhere that they are fields.
pub fn fields_of<S: TableSource>(
    words: &[u64],
    at: u64,
    source: &mut S,
) -> Result<Vec<Field<S::Place>>, Stopped> {
    let mut fields = Vec::with_capacity(words.len());
    for (number, value) in words.iter().enumerate() {
        if !source.spend(1) {
            return Err(Stopped::InTable);
        }
        fields.push(source.field(at, number, *value));
    }
    Ok(fields)
}

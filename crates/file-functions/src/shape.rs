//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the first word of a function table says about its length.

use pkcs11_module::{
    LinuxLayout, Provenance, Selection, Version, read_function_pointer, read_word_le, select,
    table_bytes,
};

/// Fields of a 2.x table. Every longer one starts with the same functions.
pub const OLD_FIELDS: usize = 68;
/// Fields of a 3.0 or 3.1 table.
pub const FIELDS_3_0: usize = 92;
/// Fields of the longest table.
pub(crate) const MOST_FIELDS: usize = 104;

/// The table that a version stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableShape {
    pub version: (u8, u8),
    pub fields: usize,
    /// Whether these are all fields of the version. A later minor version than
    /// the known ones can have more.
    pub complete: bool,
}

/// The table that starts with `word`, or `None` when no known one does. Every
/// minor version of 2.x and 3.x is taken: it only says that a table can be
/// here, and all its fields must fit then.
pub fn table_shape(word: u64) -> Option<TableShape> {
    if word & !0xffff != 0 {
        return None;
    }
    let [major, minor, ..] = word.to_le_bytes();
    // In memory a 2.x table is the old list. A 3.x one is that of an interface.
    let provenance = match major {
        2 => Provenance::LegacyFunctionList,
        3 => Provenance::StandardInterface,
        _ => return None,
    };
    let (fields, complete) = match select(provenance, Version { major, minor }) {
        Selection::Exact(fields) => (fields, true),
        Selection::KnownPrefix(fields) => (fields, false),
        Selection::Refuse => return None,
    };
    Some(TableShape {
        version: (major, minor),
        fields,
        complete,
    })
}

/// The bytes of the table that starts with `header`.
pub fn whole_table_bytes(header: &[u8], layout: LinuxLayout) -> Option<usize> {
    let shape = table_shape(read_word_le(header, layout, 0).ok()?)?;
    table_bytes(layout, shape.fields).ok()
}

/// The bytes that a table of 3.x has at least: some providers put its version
/// over an old table. For a reader that cannot get the whole table; the fields
/// still have to fit.
pub fn old_part_bytes(header: &[u8], layout: LinuxLayout) -> Option<usize> {
    let shape = table_shape(read_word_le(header, layout, 0).ok()?)?;
    if shape.version.0 != 3 {
        return None;
    }
    table_bytes(layout, OLD_FIELDS).ok()
}

/// The addresses in the first `fields` fields of the table in `bytes`, without
/// the empty ones. `None` when its version has fewer or the bytes end before.
pub fn table_addresses(bytes: &[u8], layout: LinuxLayout, fields: usize) -> Option<Vec<u64>> {
    if fields > table_shape(read_word_le(bytes, layout, 0).ok()?)?.fields {
        return None;
    }
    let words = (0..fields).map(|field| read_function_pointer(bytes, layout, field));
    let words = words.collect::<Result<Vec<_>, _>>().ok()?;
    Some(words.into_iter().filter(|word| *word != 0).collect())
}

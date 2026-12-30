//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one place that knows what PKCS#11 looks like in a library: the names
//! of its functions and of the functions that hand out a table. It knows no
//! process, no plan and no report, opens nothing by a path, and never loads or
//! runs a library.

mod names;
mod shape;
mod sweep;
mod table;

pub use names::{
    FORMS, GETTERS, GetterKind, INTERFACE_GETTER_NAMES, PREFIXES, STANDARD_GETTER_NAMES,
    export_spellings, function_id, function_names, getter_kind, spellings, standard_name_of,
};
pub use shape::{
    FIELDS_3_0, MOST_FIELDS, OLD_FIELDS, TableShape, old_part_bytes, table_addresses, table_shape,
    whole_table_bytes,
};
pub use sweep::{
    INTERFACE_NAME_BYTES, Interface, Looked, STANDARD_INTERFACE_NAME, Swept, sweep_interfaces,
    sweep_tables,
};
pub use table::{Field, FoundBy, Stopped, Table, TableSource, Work, fields_of, table_at};

#[cfg(test)]
mod tests;

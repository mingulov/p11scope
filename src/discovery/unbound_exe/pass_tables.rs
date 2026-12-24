//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The mount tables the overlay proof reads: each once per pass.

use super::index_build::{MOUNT_READ_BYTES, read_table};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// The table bytes one pass holds or spends on failed reads. Past it no
/// further table is read.
const PASS_BYTES: usize = 32 << 20;

#[derive(Default)]
struct PassTables {
    by_path: HashMap<String, Option<Rc<str>>>,
    held: usize,
}

thread_local! {
    static TABLES: RefCell<PassTables> = RefCell::default();
}

/// Forgets the tables of the pass before.
pub(crate) fn begin_probe_pass() {
    TABLES.with(|tables| *tables.borrow_mut() = PassTables::default());
}

/// The table at `path` as first read in this pass; `None` when it could not
/// be read within its bounds, which is not tried again before the next pass.
pub(super) fn table(path: &str) -> Option<Rc<str>> {
    TABLES.with(|tables| {
        let tables = &mut *tables.borrow_mut();
        if let Some(table) = tables.by_path.get(path) {
            return table.clone();
        }
        if tables.held >= PASS_BYTES {
            return None;
        }
        // A process that has ended has no table to open and costs nothing.
        let opened = std::fs::File::open(path).ok();
        let failed = if opened.is_some() {
            MOUNT_READ_BYTES as usize
        } else {
            0
        };
        let table = opened.and_then(read_table).map(Rc::<str>::from);
        tables.held += table.as_ref().map_or(failed, |table| table.len());
        tables.by_path.insert(path.to_string(), table.clone());
        table
    })
}

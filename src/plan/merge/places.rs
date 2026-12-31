//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The places one provider asks to hook. Admission charges them and the
//! build takes them by the same rule, so nothing is built without room.
use super::*;

/// What a target hangs on.
pub(super) enum Place {
    /// A manifest's claim or an export's own definition: no table of a scan
    /// decides it, so it goes wherever its module goes.
    Own,
    /// An entry of this table: it goes where the table goes.
    Entry(TableKey),
}

/// `None`: a scan target that names a table the scan does not have, which is
/// never built.
pub(super) fn place_of(
    piece: usize,
    module: &Discovered<'_>,
    target: &Target<'_>,
) -> Option<Place> {
    let Some(evidence) = &module.scan_evidence else {
        return Some(Place::Own);
    };
    let Some(index) = target.table else {
        return Some(Place::Own);
    };
    let table = evidence.tables.get(index)?;
    Some(Place::Entry(table_key(piece, index, table)))
}

/// Every place of one provider's pieces.
pub(super) struct Places {
    pub(super) own: BTreeSet<AttachKey>,
    pub(super) tables: BTreeMap<TableKey, BTreeSet<AttachKey>>,
}

impl Places {
    pub(super) fn of(group: &[Discovered<'_>]) -> Self {
        let mut places = Self {
            own: BTreeSet::new(),
            tables: BTreeMap::new(),
        };
        for (piece, module) in group.iter().enumerate() {
            for target in &module.targets {
                let key = AttachKey {
                    object: target.object,
                    file_offset: target.file_offset,
                };
                match place_of(piece, module, target) {
                    Some(Place::Own) => {
                        places.own.insert(key);
                    }
                    Some(Place::Entry(table)) => {
                        places.tables.entry(table).or_default().insert(key);
                    }
                    None => {}
                }
            }
        }
        places
    }

    pub(super) fn all(&self) -> impl Iterator<Item = &AttachKey> {
        self.own.iter().chain(self.tables.values().flatten())
    }
}

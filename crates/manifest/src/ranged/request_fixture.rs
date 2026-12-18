//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Byte-only provider model. All seven ranged payloads are distinct.
//! Archived layout changes only where the names live. Its long tail
//! is virtual in the test reader and never stored or mapped.
pub(crate) const NAMES: &[u8] = b"\0.got\0.data\0.got.plt\0";
pub(crate) const WANTED: &[&str] = &["C_GetFunctionList"];
pub(crate) const SECTIONS: usize = 2048;

#[derive(Clone)]
pub(crate) struct Model {
    pub data: Vec<u8>,
    pub length: u64,
    pub name_base: usize,
}

impl Model {
    pub fn new(wide: bool, extended: bool, tail: bool) -> Self {
        let word = if wide { 8 } else { 4 };
        let ph = if wide { 56 } else { 32 };
        let sh = if wide { 64 } else { 40 };
        let sym = if wide { 24 } else { 16 };
        let head = if wide { 64 } else { 52 };
        let name_base = if tail { 4096 } else { 1100 };
        let name_len = if tail {
            crate::ranged::RANGED_SYMBOL_SPAN_BYTES as usize + 1
        } else {
            NAMES.len()
        };
        let mut data = vec![0u8; 4096];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4..7].copy_from_slice(&[if wide { 2 } else { 1 }, 1, 1]);
        let mut put = |at: usize, n: usize, value: usize| {
            data[at..at + n].copy_from_slice(&value.to_le_bytes()[..n]);
        };
        put(16, 2, 3);
        put(18, 2, if wide { 62 } else { 3 });
        put(20, 4, 1);
        put(24 + word, word, 64);
        put(24 + 2 * word, word, SECTIONS);
        let counts = if extended {
            [65535, 0, 65535]
        } else {
            [3, 11, 5]
        };
        for (i, n) in [head, ph, counts[0], sh, counts[1], counts[2]]
            .into_iter()
            .enumerate()
        {
            put(head - 12 + 2 * i, 2, n);
        }
        let dynamic_len = word * 12;
        for (i, kind, offset, len) in [(0, 1, 0, 4096), (1, 2, 1200, dynamic_len), (2, 3, 1300, 12)]
        {
            let at = 64 + i * ph;
            put(at, 4, kind);
            put(
                at + if wide { 4 } else { 24 },
                4,
                if i == 0 { 5 } else { 4 },
            );
            for (j, n) in [offset, offset, offset, len, len].into_iter().enumerate() {
                put(at + (1 + j) * word, word, n);
            }
        }
        let strings = b"\0C_GetFunctionList\0";
        for (i, kind, offset, len, link, entry, name) in [
            (1, 11, 704, sym * 2, 2, sym, 0),
            (2, 3, 800, strings.len(), 0, 0, 0),
            (3, 2, 904, sym * 2, 4, sym, 0),
            (4, 3, 1000, 7, 0, 0, 0),
            (5, 3, name_base, name_len, 0, 0, 0),
            (6, 5, 1344, 20, 1, 4, 0),
            (7, 6, 1200, dynamic_len, 2, word * 2, 0),
            (8, 1, 1600, 8, 0, 0, 1),
            (9, 1, 1700, 8, 0, 0, 6),
            (10, 1, 1800, 8, 0, 0, 12),
        ] {
            let at = SECTIONS + i * sh;
            put(at, 4, name);
            put(at + 4, 4, kind);
            if name != 0 {
                put(at + 8, word, 2);
            }
            put(at + 8 + word, word, offset);
            put(at + 8 + 2 * word, word, offset);
            put(at + 8 + 3 * word, word, len);
            put(at + 8 + 4 * word, 4, link);
            put(at + sh - word, word, entry);
        }
        if extended {
            put(SECTIONS + 8 + 3 * word, word, 11);
            put(SECTIONS + 8 + 4 * word, 4, 5);
            put(SECTIONS + 12 + 4 * word, 4, 3);
        }
        for (i, n) in [6, 704, 5, 800, 10, strings.len(), 4, 1344, 11, sym]
            .into_iter()
            .enumerate()
        {
            put(1200 + i * word, word, n);
        }
        for (i, n) in [1, 2, 1, 0, 0].into_iter().enumerate() {
            put(1344 + 4 * i, 4, n);
        }
        let def = 704 + sym;
        let info = def + if wide { 4 } else { 12 };
        put(def, 4, 1);
        put(info, 1, 0x12);
        put(info + 2, 2, 9);
        put(def + word, word, 1400);
        data[800..800 + strings.len()].copy_from_slice(strings);
        data[1000..1007].copy_from_slice(b"\0other\0");
        data[1300..1312].copy_from_slice(b"/lib/loader\0");
        if !tail {
            data[name_base..name_base + NAMES.len()].copy_from_slice(NAMES);
        }
        Self {
            data,
            length: (name_base + name_len).max(4096) as u64,
            name_base,
        }
    }
}

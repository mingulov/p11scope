// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

// The expected lists of the two corpora in part_006, stated from the rules
// and not from any implementation.

fn expected_list(cells: &[(u8, u8, u16)], inspected: u8, flags: u8, object_flags: u32) -> AttributeListOutcome {
    let mut list = AttributeListOutcome {
        inspected,
        flags,
        object_flags,
        ..AttributeListOutcome::default()
    };
    for (cell, &(kind, status, value)) in list.cells.iter_mut().zip(cells) {
        *cell = AttrCell {
            kind,
            status,
            value,
        };
    }
    list
}

/// The six selectors of `streamed_program_six`, each read with its value.
const SIX_VALUES: [(u8, u8, u16); 6] = [
    (ak::CLASS, ast::VALUE, 4),
    (ak::KEY_TYPE, ast::VALUE, 0x1f),
    (ak::TOKEN, ast::VALUE, 1),
    (ak::VALUE_LEN, ast::VALUE, 32),
    (ak::MODULUS_BITS, ast::VALUE, 4096),
    (ak::EC_PARAMS, ast::VALUE, 1),
];

/// One creation-template slot under one perturbation of the request corpus.
fn expected_request(selector: u64, mode: u32, layout: LinuxLayout) -> AttributeListOutcome {
    let (kind, value) = match selector {
        SEL_CLASS => (ak::CLASS, 3),
        SEL_KEYTYPE => (ak::KEY_TYPE, 0x1f),
        SEL_TOKEN => (ak::TOKEN, 1),
        SEL_VALUELEN => (ak::VALUE_LEN, 32),
        SEL_MODBITS => (ak::MODULUS_BITS, 4096),
        SEL_ECPARAMS => (ak::EC_PARAMS, 1),
        _ => (ak::ABSENT, 0),
    };
    let known = kind != ak::ABSENT;
    let bytes = kind == ak::TOKEN || kind == ak::EC_PARAMS;
    let status = match mode {
        1 => ast::UNAVAILABLE,
        // One byte near the top fits a 64-bit address space only.
        2 if kind == ak::TOKEN && layout == LinuxLayout::Lp64 => ast::UNREADABLE,
        2 => ast::INVALID_SPAN,
        // A longer curve is a longer read; nothing is mapped there.
        3 if kind == ak::EC_PARAMS => ast::UNREADABLE,
        3 => ast::INVALID_LENGTH,
        4 if !bytes => ast::UNSUPPORTED,
        6..=8 => ast::UNREADABLE,
        9 if bytes => ast::UNSUPPORTED,
        10 => ast::ALIAS,
        _ => ast::VALUE,
    };
    let first = match (known, mode) {
        (false, _) | (_, 5) => (ak::ABSENT, ast::ABSENT, 0),
        _ => (kind, status, if status == ast::VALUE { value } else { 0 }),
    };
    // An unknown selector's pointer and length are never read, so their
    // failures go unnoticed.
    let header_failed = mode == 5 || (known && (mode == 6 || mode == 7));
    let flags = alf::PRESENT
        | if header_failed {
            alf::HEADER_READ_FAILURE
        } else {
            0
        };
    if mode != 10 {
        return expected_list(&[first], 1, flags, 0);
    }
    // The second slot is a two-byte boolean over the first one's value.
    let second = (ak::TOKEN, ast::INVALID_LENGTH, 0);
    let object_flags = if known { ofl::ALIAS } else { 0 };
    expected_list(&[first, second], 2, flags, object_flags)
}

/// The six-slot Get result, nine asked, under one perturbation of the first
/// two slots.
fn expected_get(mode: u32) -> AttributeListOutcome {
    let mut cells = SIX_VALUES;
    let status = match mode {
        1 => Some(ast::SIZE_ONLY),
        2 => Some(ast::INSUFFICIENT_CAPACITY),
        3 => Some(ast::UNAVAILABLE),
        4 | 5 => Some(ast::CHANGED),
        6 => Some(ast::INVALID_LENGTH),
        7 | 8 => Some(ast::UNREADABLE),
        9 => Some(ast::INVALID_SPAN),
        10 => Some(ast::ALIAS),
        11 => Some(ast::UNSUPPORTED),
        _ => None,
    };
    if let Some(status) = status {
        cells[0] = (ak::CLASS, status, 0);
    }
    let mut object_flags = 0;
    match mode {
        4 | 5 => object_flags = ofl::CHANGED_METADATA,
        10 => {
            cells[1] = (ak::TOKEN, ast::INVALID_LENGTH, 0);
            object_flags = ofl::ALIAS;
        }
        // An unknown selector at entry is never looked at again.
        12 => cells[0] = (ak::ABSENT, ast::ABSENT, 0),
        _ => (),
    }
    expected_list(&cells, 8, alf::PRESENT | alf::TRUNCATED, object_flags)
}

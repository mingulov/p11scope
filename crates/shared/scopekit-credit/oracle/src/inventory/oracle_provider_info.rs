//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle (D15): real fold_step on real tables. Applied to a scratch copy of base 656260c35 only;
//! never to product source. See oracle/README.md.

use super::{InfoJoin, MechanismRow, TokenRow, INFO_FOLD_ROWS_PER_CALL};
use crate::discovery::caller_registry::{CallerId, ModuleId};
use crate::oracle_common::{emit, fields, load};

#[test]
fn oracle_fold() {
    assert_eq!(
        INFO_FOLD_ROWS_PER_CALL, 64,
        "fold-slice bound the corpus assumes"
    );
    for (input, _) in load("fold") {
        let f = fields(&input);
        let bound: usize = f["bound"].parse().unwrap();
        let passes: usize = f["passes"].parse().unwrap();
        let mut join = InfoJoin::new();
        if !f["callers"].is_empty() {
            for (i, pair) in f["callers"].split(';').enumerate() {
                let (tokens, mechanisms) = pair.split_once(',').unwrap();
                let (tokens, mechanisms): (usize, usize) =
                    (tokens.parse().unwrap(), mechanisms.parse().unwrap());
                let caller = CallerId(1000 + i as u32);
                for slot in 0..tokens {
                    join.tokens.insert(
                        (caller, ModuleId(0), slot as u64),
                        TokenRow {
                            module: ModuleId(0),
                            caller,
                            slot: slot as u64,
                            manufacturer: None,
                            manufacturer_reason: None,
                            model: None,
                            model_reason: None,
                            hardware_major: 0,
                            hardware_minor: 0,
                            firmware_major: 0,
                            firmware_minor: 0,
                            flags: 0,
                            pin_min_len: 0,
                            pin_max_len: 0,
                            completions: 0,
                            changes: 0,
                            instance: None,
                        },
                    );
                    join.note_row_added(caller);
                }
                for slot in 0..mechanisms {
                    join.mechanisms.insert(
                        (caller, ModuleId(0), slot as u64, 0),
                        MechanismRow {
                            module: ModuleId(0),
                            caller,
                            slot: slot as u64,
                            mechanism: 0,
                            min_key_size: 0,
                            max_key_size: 0,
                            flags: 0,
                            completions: 0,
                            changes: 0,
                            instance: None,
                        },
                    );
                    join.note_row_added(caller);
                }
                join.enqueue_fold(caller);
            }
        }
        let mut splits = Vec::new();
        let mut more = false;
        for _ in 0..passes {
            let before = join.fold_visits;
            more = join.fold_step(bound);
            splits.push(join.fold_visits - before);
            if !more {
                break;
            }
        }
        let splits = splits
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        emit(
            "fold",
            &input,
            format!(
                "more={} visits={} splits={splits}",
                u8::from(more),
                join.fold_visits
            ),
        );
    }
}

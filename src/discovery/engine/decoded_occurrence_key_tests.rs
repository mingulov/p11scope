//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;
use crate::discovery::identity::test_fixture::{SHA, overlay, pin_set};
use std::borrow::Cow;

#[test]
fn target_occurrences_compare_like_the_owned_key() {
    let pins = pin_set(&[(overlay(1), SHA, 1), (overlay(2), SHA, 1)], true);
    let keys: Vec<PinnedTimingKey> = pins
        .pinned()
        .map(|pin| pins.owned_timing_key(pin.id).unwrap())
        .collect();
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1]);
    let target =
        |module: u32, name: Cow<'static, str>, key: usize, offset: u64| DecodedOccurrence::Target {
            module: plan::ModuleId(module),
            name,
            object: Arc::new(keys[key].clone()),
            file_offset: offset,
            occurrence: 0,
        };
    assert_eq!(
        target(0, Cow::Borrowed("C_Sign"), 0, 8),
        target(0, Cow::Owned("C_Sign".to_string()), 0, 8)
    );
    let mut set = BTreeSet::new();
    assert!(set.insert(target(0, Cow::Borrowed("C_Sign"), 0, 8)));
    assert!(!set.insert(target(0, Cow::Owned("C_Sign".into()), 0, 8)));
    let shapes: [(u32, &'static str, usize, u64); 6] = [
        (1, "C_Init", 0, 1),
        (0, "C_Sign", 1, 8),
        (0, "C_Sign", 0, 9),
        (0, "C_Final", 1, 2),
        (0, "C_Sign", 0, 8),
        (0, "C_SignInit", 0, 0),
    ];
    for (module, name, key, offset) in shapes {
        set.insert(target(module, Cow::Owned(name.to_string()), key, offset));
    }
    let mut owned: Vec<_> = shapes
        .iter()
        .map(|(module, name, key, offset)| (*module, name.to_string(), keys[*key].clone(), *offset))
        .collect();
    owned.sort();
    owned.dedup();
    let ordered: Vec<_> = set
        .iter()
        .map(|occurrence| match occurrence {
            DecodedOccurrence::Target {
                module,
                name,
                object,
                file_offset,
                ..
            } => (module.0, name.to_string(), (**object).clone(), *file_offset),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(ordered, owned);
}

/// The comparison fast paths (§8.3) preserve owned-tuple order
/// exactly: same-static borrows, borrowed-vs-owned twins,
/// prefix-sharing names, and occurrence ties all order like the
/// owned `(module, name, object, offset, occurrence)` tuple.
#[test]
fn target_order_matches_owned_tuples_across_borrowed_and_owned_names() {
    let pins = pin_set(&[(overlay(1), SHA, 1), (overlay(2), SHA, 1)], true);
    let keys: Vec<PinnedTimingKey> = pins
        .pinned()
        .map(|pin| pins.owned_timing_key(pin.id).unwrap())
        .collect();
    assert_eq!(keys.len(), 2);
    let target =
        |module: u32, name: Cow<'static, str>, key: usize, offset: u64, occurrence: usize| {
            DecodedOccurrence::Target {
                module: plan::ModuleId(module),
                name,
                object: Arc::new(keys[key].clone()),
                file_offset: offset,
                occurrence,
            }
        };
    // (module, name, borrowed?, key, offset, occurrence).
    let shapes: [(u32, &'static str, bool, usize, u64, usize); 9] = [
        (0, "C_Sign", true, 0, 8, 0),
        (0, "C_Sign", true, 0, 8, 0),
        (0, "C_Sign", false, 0, 8, 1),
        (0, "C_SignInit", true, 0, 0, 0),
        (0, "C_Final", false, 1, 2, 0),
        (1, "C_Init", true, 0, 1, 0),
        (0, "C_Sign", false, 1, 8, 0),
        (0, "C_GetInfo", true, 1, 8, 0),
        (0, "C_GetInfo", false, 0, 8, 0),
    ];
    let mut set = BTreeSet::new();
    for (module, name, borrowed, key, offset, occurrence) in shapes {
        let name = if borrowed {
            Cow::Borrowed(name)
        } else {
            Cow::Owned(name.to_string())
        };
        set.insert(target(module, name, key, offset, occurrence));
    }
    let mut owned: Vec<_> = shapes
        .iter()
        .map(|(module, name, _, key, offset, occurrence)| {
            (
                *module,
                name.to_string(),
                keys[*key].clone(),
                *offset,
                *occurrence,
            )
        })
        .collect();
    owned.sort();
    owned.dedup();
    let ordered: Vec<_> = set
        .iter()
        .map(|occurrence| match occurrence {
            DecodedOccurrence::Target {
                module,
                name,
                object,
                file_offset,
                occurrence,
            } => (
                module.0,
                name.to_string(),
                (**object).clone(),
                *file_offset,
                *occurrence,
            ),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(ordered, owned);
}

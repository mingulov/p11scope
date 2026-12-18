//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use p11scope_manifest::maps::{Device, ObjectKey};
use std::path::Path;

/// The `(device, inode)` a mapping of this file would show — the key every pin is
/// stored under.
pub(super) fn manifest_key(path: &Path) -> p11scope_manifest::maps::ObjectKey {
    let file = p11scope_manifest::identity::open_object(path).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    p11scope_manifest::maps::ObjectKey {
        device: p11scope_manifest::maps::Device {
            major: key.device_major,
            minor: key.device_minor,
        },
        inode: key.inode,
    }
}

pub(super) fn missing_on_provider_device(provider: ObjectKey, peers: &[ObjectKey]) -> ObjectKey {
    // With n peers plus this provider, at least one of the first
    // n + 2 positive inode numbers is unused on this device.
    (1..=peers.len() as u64 + 2)
        .map(|inode| ObjectKey { inode, ..provider })
        .find(|key| *key != provider && !peers.contains(key))
        .expect("one more candidate than filed identities")
}

#[test]
fn rejected_identity_never_aliases_a_filed_peer() {
    let key = |minor, inode| ObjectKey {
        device: Device { major: 8, minor },
        inode,
    };
    for (provider, peers, expected) in [
        (key(1, 1), [key(1, 2), key(1, 3)], key(1, 4)),
        (key(1, 1), [key(1, 3), key(1, 2)], key(1, 4)),
        (key(1, u64::MAX), [key(1, 1), key(1, 2)], key(1, 3)),
        (key(1, 2), [key(3, 1), key(1, 3)], key(1, 1)),
    ] {
        assert_eq!(missing_on_provider_device(provider, &peers), expected);
    }
}

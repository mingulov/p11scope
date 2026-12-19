//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Build-ID identity of a parsed object, split from `identity.rs`.

use super::{IdentityKind, MAX_BUILD_ID_BYTES, ObjectIdentity, hex};
use object::Object as _;

/// Identity for a parsed object with a whole-file SHA-256: the GNU
/// build ID when exactly one valid one is present (1..=64 bytes),
/// else the digest with a note. Shared by the whole-file and bounded
/// inspections so both report the same identities for complete bytes.
// object reads the build-id from PT_NOTE program headers too, so a
// stripped section table does not lose it (review finding, 2026-08-11).
pub(super) fn identify_parsed_object(object: &object::File<'_>, sha256: &str) -> ObjectIdentity {
    match object.build_id() {
        Ok(Some(id)) if id.is_empty() || id.len() > MAX_BUILD_ID_BYTES => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: Some(format!(
                "GNU build-id is {} bytes (expected 1..={MAX_BUILD_ID_BYTES}); using SHA-256",
                id.len()
            )),
        },
        Ok(Some(id)) => ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some(hex(id)),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: None,
        },
        Ok(None) => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: None,
        },
        Err(error) => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: Some(format!("build-id read failed: {error}")),
        },
    }
}

pub(super) fn unavailable(note: String) -> ObjectIdentity {
    ObjectIdentity {
        kind: IdentityKind::Unavailable,
        value: None,
        sha256: None,
        reusable: false,
        note: Some(note),
    }
}

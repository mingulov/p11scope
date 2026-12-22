//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture hashing helper.
use super::*;

pub(super) fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest as _, Sha256};
    let bytes = std::fs::read(path)?;
    Ok(scopekit_heldfile::hex(&Sha256::digest(&bytes)))
}

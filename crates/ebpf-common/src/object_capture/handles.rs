//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: crates/ebpf-common/src/object_capture.rs
//!
//! Return-side derive authorization.

use super::*;

/// Derive return authorization from data only: accepted entry evidence,
/// `CKR_OK`, an existing `MECHANISM_VALUE` return capture exactly equal to
/// the entry code. No reader is taken: no extra return mechanism read exists.
pub fn authorize_derive_return(
    entry: DeriveEntry,
    rv: u64,
    return_mechanism_status: u32,
    return_mechanism: u64,
) -> bool {
    let DeriveEntry::Accepted(accepted) = entry else {
        return false;
    };
    rv == CKR_OK
        && return_mechanism_status == capture::MECHANISM_VALUE
        && return_mechanism == derive_mechanism_code(accepted)
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/provider_info.rs
use super::*;

// Spec §17.1 oracles: struct spans and read ranges. These numbers
// are transcribed from the design, NOT from the implementation
// consts below — if the implementation drifts, these twins fail.
pub(super) const CK_INFO_SPAN: [(u8, usize); 2] = [(INFO_LAYOUT_LP64, 88), (INFO_LAYOUT_ILP32, 76)];
pub(super) const CK_INFO_RANGES_LP64: [(usize, usize); 2] = [(0, 34), (40, 42)];
pub(super) const CK_INFO_RANGES_ILP32: [(usize, usize); 2] = [(0, 34), (36, 38)];
pub(super) const TOKEN_SPAN: [(u8, usize); 2] = [(INFO_LAYOUT_LP64, 208), (INFO_LAYOUT_ILP32, 160)];
pub(super) const TOKEN_RANGES_LP64: [(usize, usize); 4] = [(32, 48), (96, 8), (136, 16), (184, 4)];
pub(super) const TOKEN_RANGES_ILP32: [(usize, usize); 4] = [(32, 48), (96, 4), (116, 8), (140, 4)];
pub(super) const MECH_SPAN: [(u8, usize); 2] = [(INFO_LAYOUT_LP64, 24), (INFO_LAYOUT_ILP32, 12)];

pub(super) fn padded(text: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![b' '; len];
    let take = text.len().min(len);
    out[..take].copy_from_slice(&text[..take]);
    out
}

pub(super) fn full_ck_info_lp64() -> [u8; 88] {
    let mut info = [0xAAu8; 88];
    info[0..2].copy_from_slice(&[3, 1]);
    info[2..34].copy_from_slice(&padded(b"SoftHSM", 32));
    info[34..40].fill(0xAA); // pad: never fetched
    info[40..48].copy_from_slice(&0u64.to_le_bytes());
    info[48..80].copy_from_slice(&padded(b"SoftHSM v2", 32));
    info[80..82].copy_from_slice(&[2, 6]);
    info[82..88].fill(0xAA); // tail pad: never fetched
    info
}

pub(super) fn full_ck_info_ilp32() -> [u8; 76] {
    let mut info = [0xAAu8; 76];
    info[0..2].copy_from_slice(&[3, 1]);
    info[2..34].copy_from_slice(&padded(b"SoftHSM", 32));
    // Pad [34..36) stays sentinel: never fetched.
    info[36..40].copy_from_slice(&0u32.to_le_bytes());
    info[40..72].copy_from_slice(&padded(b"SoftHSM v2", 32));
    info[72..74].copy_from_slice(&[2, 6]);
    // Tail pad [74..76) stays sentinel: never fetched.
    info
}

pub(super) fn full_token_lp64() -> [u8; 208] {
    let mut token = [0xAAu8; 208];
    // Excluded §17.2 bytes stay sentinel: label, serial, session
    // counts, memory sizes, utcTime must never reach the output.
    token[32..64].copy_from_slice(&padded(b"TokenMfr", 32));
    token[64..80].copy_from_slice(&padded(b"Model-X", 16));
    token[96..104].copy_from_slice(&0x06u64.to_le_bytes());
    // Realistic asymmetric PIN policy: ulMaxPinLen @136, then
    // ulMinPinLen @144 (spec §17.1; max > min, so a min/max
    // swap fails the exact asserts below).
    token[136..144].copy_from_slice(&255u64.to_le_bytes());
    token[144..152].copy_from_slice(&4u64.to_le_bytes());
    token[184..186].copy_from_slice(&[2, 6]);
    token[186..188].copy_from_slice(&[2, 7]);
    token
}

pub(super) fn full_mech_lp64() -> [u8; 24] {
    let mut mech = [0u8; 24];
    mech[0..8].copy_from_slice(&1024u64.to_le_bytes());
    mech[8..16].copy_from_slice(&4096u64.to_le_bytes());
    mech[16..24].copy_from_slice(&1u64.to_le_bytes());
    mech
}

pub(super) fn full_token_ilp32() -> [u8; 160] {
    let mut token = [0xAAu8; 160];
    token[32..64].copy_from_slice(&padded(b"TokenMfr", 32));
    token[64..80].copy_from_slice(&padded(b"Model-X", 16));
    token[96..100].copy_from_slice(&0x06u32.to_le_bytes());
    // ia32 mirrors LP64: ulMaxPinLen @116, ulMinPinLen @120.
    token[116..120].copy_from_slice(&255u32.to_le_bytes());
    token[120..124].copy_from_slice(&4u32.to_le_bytes());
    token[140..142].copy_from_slice(&[2, 6]);
    token[142..144].copy_from_slice(&[2, 7]);
    token
}

pub(super) fn payload_of(full: &[u8], ranges: &[(usize, usize)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (off, len) in ranges {
        payload.extend_from_slice(&full[*off..*off + *len]);
    }
    payload
}

pub(super) fn record_bytes(
    kind: u8,
    layout: u8,
    payload: &[u8],
    slot: u64,
    mechanism: u64,
    cookie: u64,
) -> Vec<u8> {
    let mut record = vec![0u8; INFO_RECORD_LEN];
    record[0..4].copy_from_slice(&7u32.to_le_bytes());
    record[4] = kind;
    record[5] = layout;
    record[8..12].copy_from_slice(&4242u32.to_le_bytes());
    record[16..24].copy_from_slice(&cookie.to_le_bytes());
    record[24..32].copy_from_slice(&9u64.to_le_bytes());
    record[32..40].copy_from_slice(&slot.to_le_bytes());
    record[40..48].copy_from_slice(&mechanism.to_le_bytes());
    record[48..50].copy_from_slice(&INFO_VERSION.to_le_bytes());
    record[50] = kind;
    record[51] = INFO_STATUS_OK;
    record[52] = layout;
    record[53] = payload.len() as u8;
    record[56..56 + payload.len()].copy_from_slice(payload);
    record
}

pub(super) fn provider_record() -> Vec<u8> {
    let full = full_ck_info_lp64();
    let payload = payload_of(&full, &CK_INFO_RANGES_LP64);
    assert_eq!(payload.len(), 76);
    record_bytes(INFO_KIND_PROVIDER, INFO_LAYOUT_LP64, &payload, 0, 0, 11)
}

pub(super) fn provider_record_ilp32() -> Vec<u8> {
    let full = full_ck_info_ilp32();
    let payload = payload_of(&full, &CK_INFO_RANGES_ILP32);
    assert_eq!(payload.len(), 72);
    record_bytes(INFO_KIND_PROVIDER, INFO_LAYOUT_ILP32, &payload, 0, 0, 11)
}

pub(super) fn token_record_ilp32() -> Vec<u8> {
    let full = full_token_ilp32();
    let payload = payload_of(&full, &TOKEN_RANGES_ILP32);
    assert_eq!(payload.len(), 64);
    record_bytes(INFO_KIND_TOKEN, INFO_LAYOUT_ILP32, &payload, 3, 0, 11)
}

//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tail-jump wrapper detection (v081, kryoptic F-R6-1).
//!
//! A tail-jump wrapper (kryoptic's exported `C_GetInterface`,
//! `C_GetFunctionList`, `C_GetInterfaceList`) is a tiny body ending
//! in an unconditional jump: it fires its entry probe, transfers
//! control to the implementation (whose entry probe fires too), and
//! never executes a return, so one application call shows two
//! entries with one return. Scoring both entries as calls would
//! double-count; worse, an unmarked wrapper strands its nesting
//! frame (its return never fires) and every later same-object call
//! on the thread would suppress. Userspace marks these slots
//! ([`SLOT_OBJECT_TAIL`](p11scope_ebpf_common::nest::SLOT_OBJECT_TAIL))
//! from their bytes at attach; BPF completes the app-called wrapper
//! at the jump target's single return (the tail cascade).
//!
//! The matcher is positional over exact byte patterns, never a
//! generic length decoder, so it cannot misalign into a false
//! positive: `[endbr64]? [push rbp]? [mov rbp,rsp]? [pop rbp]?
//! jmp`, total within [`TAIL_SCAN_MAX`] bytes, `jmp` any unconditional
//! form (relative 8/32, absolute indirect, register). The supported
//! wrapper encodings are x86-64; ia32 has no separate decoding model
//! (`endbr32` and the non-REX frame setup are not recognized). An
//! ia32 tail wrapper can therefore stay unmarked and leave the stuck
//! frame described above. Anything else —
//! calls, returns, branches, syscalls, longer bodies, unreadable
//! bytes — is not a tail wrapper (fail-open to normal nesting, with
//! the streak breaker bounding an unrecognized shape).

use crate::discovery::identity::{PinnedObjectId, PinnedObjects};

/// Bytes scanned from a slot's file offset; kryoptic's wrappers are
/// 9-11 bytes, and anything longer is not a minimal wrapper.
pub(crate) const TAIL_SCAN_MAX: usize = 16;

/// True when `bytes` (read from a slot's file offset) is exactly a
/// tail-jump wrapper body: an optional CET landing pad, an optional
/// canonical frame dance, then a terminal unconditional jump. The
/// match must complete inside `bytes`; trailing bytes (padding past
/// the jump) are ignored.
pub(crate) fn is_tail_jump_body(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    if let Some(after) = rest.strip_prefix(&[0xF3, 0x0F, 0x1E, 0xFA]) {
        rest = after;
    }
    if let Some(after) = rest.strip_prefix(&[0x55]) {
        rest = after;
    }
    if let Some(after) = rest.strip_prefix(&[0x48, 0x89, 0xE5]) {
        rest = after;
    }
    if let Some(after) = rest.strip_prefix(&[0x5D]) {
        rest = after;
    }
    // Terminal unconditional jump, any target form.
    if rest.first() == Some(&0xEB) {
        return rest.len() >= 2;
    }
    if rest.first() == Some(&0xE9) {
        return rest.len() >= 5;
    }
    if rest.len() >= 2 && rest[0] == 0xFF && rest[1] == 0x25 {
        return rest.len() >= 6;
    }
    if rest.len() >= 2 && rest[0] == 0xFF && (0xE0..=0xE7).contains(&rest[1]) {
        return true;
    }
    false
}

/// True when the slot's file bytes verify it as a tail-jump wrapper.
/// Reads at most [`TAIL_SCAN_MAX`] bytes through the pinned object's
/// held file (never its pathname). Unreadable, short, or
/// non-matching bytes read false (fail-open to normal nesting).
pub(crate) fn is_tail_slot(
    objects: &PinnedObjects,
    object: PinnedObjectId,
    file_offset: u64,
) -> bool {
    use std::os::unix::fs::FileExt;
    let Some(file) = objects.file_for(object) else {
        return false;
    };
    let mut buf = [0u8; TAIL_SCAN_MAX];
    let mut read = 0;
    while read < buf.len() {
        match file.read_at(&mut buf[read..], file_offset + read as u64) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(_) => return false,
        }
    }
    if read == 0 {
        return false;
    }
    is_tail_jump_body(&buf[..read])
}

#[cfg(test)]
mod tests {
    use super::is_tail_jump_body;

    // kryoptic 1.5.2-4.fc44 libkryoptic_pkcs11.so, file offsets
    // 0x8e50/0x8e60/0x8e70 (verified against the sm1-pinned sha256):
    // push rbp; mov rbp,rsp; pop rbp; jmp *[rip+disp].
    const KRYOPTIC_INDIRECT: [u8; 11] = [
        0x55, 0x48, 0x89, 0xE5, 0x5D, 0xFF, 0x25, 0x45, 0xBF, 0x1F, 0x00,
    ];
    // Same .so, offset 0x8e80 (internal): frame dance + direct jmp.
    const KRYOPTIC_DIRECT: [u8; 10] = [0x55, 0x48, 0x89, 0xE5, 0x5D, 0xE9, 0xC6, 0x33, 0x14, 0x00];
    // Same .so, offset 0x8e40 shape: endbr64 + direct jmp.
    const ENDBR_DIRECT: [u8; 9] = [0xF3, 0x0F, 0x1E, 0xFA, 0xE9, 0x77, 0xFF, 0xFF, 0xFF];
    // Same .so, real implementation entries (0x78550/0x786a0/0x78700):
    // genuine frames that call and return, never wrappers.
    const KRYOPTIC_IMPL_A: [u8; 8] = [0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56];
    const KRYOPTIC_IMPL_B: [u8; 8] = [0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x40];

    #[test]
    fn kryoptic_export_wrappers_match() {
        assert!(is_tail_jump_body(&KRYOPTIC_INDIRECT));
        // Trailing padding past the jump is ignored.
        let mut padded = [0x90u8; 16];
        padded[..KRYOPTIC_INDIRECT.len()].copy_from_slice(&KRYOPTIC_INDIRECT);
        assert!(is_tail_jump_body(&padded));
    }

    #[test]
    fn direct_and_endbr_forms_match() {
        assert!(is_tail_jump_body(&KRYOPTIC_DIRECT));
        assert!(is_tail_jump_body(&ENDBR_DIRECT));
    }

    #[test]
    fn bare_jumps_match() {
        assert!(is_tail_jump_body(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]));
        assert!(is_tail_jump_body(&[0xE9, 0x00, 0x00, 0x00, 0x00]));
        assert!(is_tail_jump_body(&[0xEB, 0xFE]));
        assert!(is_tail_jump_body(&[0xFF, 0xE0]));
        assert!(is_tail_jump_body(&[0xFF, 0xE7]));
    }

    #[test]
    fn prologue_subsets_match() {
        // push + indirect jump, no frame mov/pop.
        assert!(is_tail_jump_body(&[
            0x55, 0xFF, 0x25, 0x01, 0x00, 0x00, 0x00
        ]));
        // Frame mov without push/pop.
        assert!(is_tail_jump_body(&[
            0x48, 0x89, 0xE5, 0xE9, 0x01, 0x00, 0x00, 0x00
        ]));
    }

    #[test]
    fn calls_returns_and_branches_reject() {
        // Frameless call wrapper: normal nesting, never tail.
        assert!(!is_tail_jump_body(&[0xE8, 0x01, 0x00, 0x00, 0x00, 0xC3]));
        // Call before the jump: the call returns here.
        assert!(!is_tail_jump_body(&[
            0x55, 0x48, 0x89, 0xE5, 0xE8, 0x01, 0x00, 0x00, 0x00, 0x5D, 0xE9, 0x02, 0x00, 0x00,
            0x00,
        ]));
        // Return-terminated.
        assert!(!is_tail_jump_body(&[0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3]));
        // Conditional branch inside.
        assert!(!is_tail_jump_body(&[
            0x55, 0x74, 0x02, 0xE9, 0x01, 0x00, 0x00, 0x00
        ]));
        // Indirect call (FF /2), not jump.
        assert!(!is_tail_jump_body(&[
            0x55, 0xFF, 0x15, 0x01, 0x00, 0x00, 0x00
        ]));
        // int3 / syscall shapes.
        assert!(!is_tail_jump_body(&[0xCC, 0xE9, 0x01, 0x00, 0x00, 0x00]));
        assert!(!is_tail_jump_body(&[
            0x0F, 0x05, 0xE9, 0x01, 0x00, 0x00, 0x00
        ]));
    }

    #[test]
    fn truncated_and_empty_reads_reject() {
        assert!(!is_tail_jump_body(&[]));
        assert!(!is_tail_jump_body(&[0x55, 0x48]));
        // Jump opcode without its displacement.
        assert!(!is_tail_jump_body(&[
            0x55, 0x48, 0x89, 0xE5, 0x5D, 0xE9, 0x01
        ]));
        assert!(!is_tail_jump_body(&[0xFF]));
        // Out-of-order prologue: not the canonical shape.
        assert!(!is_tail_jump_body(&[
            0x48, 0x89, 0xE5, 0x55, 0xE9, 0x01, 0x00, 0x00, 0x00
        ]));
    }

    #[test]
    fn unknown_bytes_reject() {
        // Ordinary function body bytes.
        assert!(!is_tail_jump_body(&[
            0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x89, 0x7D, 0xFC, 0x48, 0x89, 0x75,
            0xF0, 0x8B,
        ]));
        assert!(!is_tail_jump_body(&[0x90, 0x90, 0x90, 0x90]));
    }

    #[test]
    fn kryoptic_implementation_entries_reject() {
        // Same prologue start as the wrappers, then real frame code.
        assert!(!is_tail_jump_body(&KRYOPTIC_IMPL_A));
        assert!(!is_tail_jump_body(&KRYOPTIC_IMPL_B));
    }
}

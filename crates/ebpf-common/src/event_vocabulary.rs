//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/lib.rs
//!
//! Mechanism shapes, attribute bits, event types, capture flags and ring sizes.

/// Mechanism parameter shape codes. Userspace maps the registry's shape
/// string to one of these and publishes it into MECH_SHAPE, keyed by
/// mechanism id; only shapes this phase decodes get a non-NONE code, and
/// an absent/unrecognized shape degrades to NONE (decode nothing) — the
/// Unknown shapes degrade to no parameter capture.
///
/// `GCM` is the *registry-level* code only: it is what `MECH_SHAPE` maps a
/// GCM-capable mechanism id to (`shapes::code_for`), and what
/// `decode_params` looks up to decide "attempt a GCM decode for this
/// mechanism." It is never the code an actual decoded `Event` carries —
/// `CK_GCM_PARAMS` has two incompatible struct layouts in the wild (see
/// `GCM_V220`/`GCM_V240`), and which one applied is only known once
/// `ulParameterLen` is read at decode time, so the decode result is
/// tagged with the specific layout, not the generic `GCM` code.
pub mod shape {
    pub const NONE: u32 = 0;
    pub const RSA_PKCS_PSS: u32 = 1;
    pub const GCM: u32 = 2;
    /// A `CK_GCM_PARAMS` decoded per the legacy PKCS#11 v2.20 layout:
    /// `pIv`@0 `ulIvLen`@8 `pAAD`@16 `ulAADLen`@24 `ulTagBits`@32, 40 bytes
    /// total (`ulParameterLen == 40`).
    pub const GCM_V220: u32 = 3;
    /// A `CK_GCM_PARAMS` decoded per the current v2.40/OASIS layout, which
    /// inserts `ulIvBits` at offset 16 and pushes the rest out: `pIv`@0
    /// `ulIvLen`@8 `ulIvBits`@16 `pAAD`@24 `ulAADLen`@32 `ulTagBits`@40, 48
    /// bytes total (`ulParameterLen == 48`) — what `cryptoki_sys::CK_GCM_PARAMS`
    /// actually is.
    pub const GCM_V240: u32 = 4;
}

/// MECH_SHAPE map capacity. 336 mechanisms are registered upstream today;
/// this covers that several times over.
pub const MAX_MECH_SHAPES: u32 = 1024;

/// Bit positions for policy-allowlisted boolean attributes in attr_bools bitmask.
/// Each bit represents whether that attribute was observed as true.
pub mod attr_bool {
    pub const TYPES_AND_BITS: [(u32, u32); 11] = [
        (0x01, 0),
        (0x02, 1),
        (0x103, 2),
        (0x104, 3),
        (0x105, 4),
        (0x106, 5),
        (0x107, 6),
        (0x108, 7),
        (0x10A, 8),
        (0x10C, 9),
        (0x162, 10),
    ];
    /// CKA_TOKEN (PKCS#11 type 0x01) — bit 0
    pub const TOKEN: u32 = 1 << 0;
    /// CKA_PRIVATE (PKCS#11 type 0x02) — bit 1
    pub const PRIVATE: u32 = 1 << 1;
    /// CKA_SENSITIVE (PKCS#11 type 0x103) — bit 2
    pub const SENSITIVE: u32 = 1 << 2;
    /// CKA_ENCRYPT (PKCS#11 type 0x104) — bit 3
    pub const ENCRYPT: u32 = 1 << 3;
    /// CKA_DECRYPT (PKCS#11 type 0x105) — bit 4
    pub const DECRYPT: u32 = 1 << 4;
    /// CKA_WRAP (PKCS#11 type 0x106) — bit 5
    pub const WRAP: u32 = 1 << 5;
    /// CKA_UNWRAP (PKCS#11 type 0x107) — bit 6
    pub const UNWRAP: u32 = 1 << 6;
    /// CKA_SIGN (PKCS#11 type 0x108) — bit 7
    pub const SIGN: u32 = 1 << 7;
    /// CKA_VERIFY (PKCS#11 type 0x10A) — bit 8
    pub const VERIFY: u32 = 1 << 8;
    /// CKA_DERIVE (PKCS#11 type 0x10C) — bit 9
    pub const DERIVE: u32 = 1 << 9;
    /// CKA_EXTRACTABLE (PKCS#11 type 0x162) — bit 10
    pub const EXTRACTABLE: u32 = 1 << 10;

    /// Map a PKCS#11 attribute type to its bit position, if allowlisted.
    /// Returns Some(bit_position) for recognized attributes, None otherwise.
    pub const fn bit_for_attr_type(attr_type: u64) -> Option<u32> {
        if attr_type > u32::MAX as u64 {
            return None;
        }
        let attr_type = attr_type as u32;
        let mut index = 0;
        while index < TYPES_AND_BITS.len() {
            if TYPES_AND_BITS[index].0 == attr_type {
                return Some(TYPES_AND_BITS[index].1);
            }
            index += 1;
        }
        None
    }
}

/// Sentinels. Zero is a legal PKCS#11 value for some of these, so absence
/// gets its own out-of-band marker.
pub const MECH_NONE: u64 = u64::MAX;
pub const SESSION_NONE: u64 = u64::MAX;
pub const USER_TYPE_NONE: u32 = u32::MAX;
pub const FUNCTION_NONE: u32 = u32::MAX;

/// A login user type as a START row carries it: CKU_SO, CKU_USER,
/// CKU_CONTEXT_SPECIFIC or `USER_TYPE_NONE`. It is made only from a complete
/// target word, so a producer cannot store a narrowed one.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoginUserType(u32);

impl LoginUserType {
    pub const NONE: Self = Self(USER_TYPE_NONE);

    /// Preserve only the three exact values. The whole word is compared
    /// before narrowing so an unknown LP64 value cannot alias a recognized
    /// login type or its semantic exemption.
    #[inline(always)]
    pub const fn from_word(raw: u64) -> Self {
        match raw {
            0..=2 => Self(raw as u32),
            _ => Self::NONE,
        }
    }

    #[inline(always)]
    pub const fn code(self) -> u32 {
        self.0
    }
}

/// Longest published standard function name in the 3.2 table.
pub const FUNCTION_NAME_MAX_BYTES: usize = 27;

/// Exact bounded C-string key for the immutable standard async catalog.
/// The extra zero byte avoids implicit tail padding in the 32-byte map key.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct FunctionNameKey {
    pub len: u32,
    pub bytes: [u8; FUNCTION_NAME_MAX_BYTES + 1],
}

impl FunctionNameKey {
    pub fn from_bytes(snapshot: &[u8]) -> Option<Self> {
        if snapshot.len() > FUNCTION_NAME_MAX_BYTES + 2 {
            return None;
        }
        let len = snapshot.iter().position(|byte| *byte == 0)?;
        if len > FUNCTION_NAME_MAX_BYTES {
            return None;
        }
        let mut key = Self {
            len: len as u32,
            ..Self::default()
        };
        key.bytes[..len].copy_from_slice(&snapshot[..len]);
        Some(key)
    }
}

/// Only immediate success or pending means the provider accepted enough of a
/// mechanism-bearing request for safe return-time membership capture.
pub const fn return_allows_mechanism(rv: u64) -> bool {
    matches!(rv, 0 | 0x204)
}

pub mod event_type {
    pub const CALL: u32 = 0;
    pub const FORK: u32 = 1;
    /// Process creation with `CLONE_INTO_CGROUP`; the private marker carries
    /// no clone flags or other task data across the Event ABI.
    pub const FORK_INTO_CGROUP: u32 = 2;
}

pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Classify task_newtask without carrying clone flags through the Event ABI.
pub const fn classify_task_newtask(clone_flags: u64) -> Option<u32> {
    if clone_flags & CLONE_THREAD != 0 {
        None
    } else if clone_flags & CLONE_INTO_CGROUP != 0 {
        Some(event_type::FORK_INTO_CGROUP)
    } else {
        Some(event_type::FORK)
    }
}

/// Capture-state bits stored in CallStart/Event. Pointer values themselves
/// never cross the boundary except C_OpenSession's temporary out-pointer.
pub mod capture {
    pub const MECHANISM_MASK: u32 = 0b11;
    pub const MECHANISM_NONE: u32 = 0;
    pub const MECHANISM_NULL: u32 = 1;
    pub const MECHANISM_UNREADABLE: u32 = 2;
    pub const MECHANISM_VALUE: u32 = 3;

    pub const OUTPUT_SHIFT: u32 = 2;
    pub const OUTPUT_MASK: u32 = 0b11 << OUTPUT_SHIFT;
    pub const OUTPUT_NONE: u32 = 0 << OUTPUT_SHIFT;
    pub const OUTPUT_NULL: u32 = 1 << OUTPUT_SHIFT;
    pub const OUTPUT_NON_NULL: u32 = 2 << OUTPUT_SHIFT;
    pub const OUTPUT_UNREADABLE: u32 = 3 << OUTPUT_SHIFT;

    pub const ARG_READ_FAILURE: u32 = 1 << 4;
    pub const ASYNC_SESSION: u32 = 1 << 5;
    pub const ASYNC_VALUE_UNREADABLE: u32 = 1 << 6;
    /// The published mechanism id is outside `MECH_SHAPE` (no registry
    /// membership, no parameter shape). Set by the Detailed return path
    /// only (the journal lane keeps withholding), beside
    /// `MECHANISM_VALUE`: the id and its call/error counts are
    /// published, parameters stay undecoded, and the
    /// `EVIDENCE_UNREGISTERED_MECHANISMS` total still counts every
    /// occurrence in both lanes. Orthogonal to the state enums above:
    /// masked comparisons are unaffected. Set at entry only by the
    /// unsafe diagnostic arm (whose builds never carry the journal
    /// object); the frozen journal BEGIN `CAPTURE_MASK` refuses it.
    /// Never cleared.
    pub const MECHANISM_UNREGISTERED: u32 = 1 << 7;

    /// The slot's `SLOT_COUNT_ONLY` bit as the entry saw it,
    /// stored in `CallStart.capture` for the return. Transport-only:
    /// outside every capture state and flag (all masked comparisons
    /// keep working with it set) and outside the frozen H7 capture
    /// mask (a switched call Skips or Gaps in `begin_action`, never
    /// Call, so the native BEGIN capture check never sees it). The
    /// return resolves this stored bit and masks it from the emitted
    /// capture word, so a userspace flip between entry and return
    /// cannot split the call.
    pub const COUNT_ONLY_SWITCHED: u32 = 1 << 8;

    /// The stored-bit contribution for an entry that observed
    /// `switched`: the transport bit, or zero.
    pub const fn switched_flag(switched: bool) -> u32 {
        if switched {
            COUNT_ONLY_SWITCHED
        } else {
            0
        }
    }

    /// Whether the entry observed the slot switched.
    pub const fn switched_at_entry(capture: u32) -> bool {
        capture & COUNT_ONLY_SWITCHED != 0
    }

    /// The emitted capture word: the transport bit cleared.
    pub const fn without_switch_bit(capture: u32) -> u32 {
        capture & !COUNT_ONLY_SWITCHED
    }
}

/// Ring buffer capacity in bytes. Must be a power of two and page-aligned.
/// 32 MiB holds 89,240 current 368-byte event records (+8 header bytes each),
/// about 170 ms of observer stall at the fastest measured hosted-runner rate
/// (about 528k calls/s, one record per call) and about 470 ms at 190k
/// calls/s, which covers the 166-672 ms drain stalls seen on a loaded host
/// for all but the worst. The 4 MiB default held 11,155 (about 21 ms) and
/// overflowed on a fast runner during a 24 ms drain gap; the 256 KiB
/// default before it held 780 (audit F1). One ring per capture session,
/// shared by all CPUs, charged as locked kernel memory (about 33.7 MB). The
/// `small-ring` feature (off by default; the default build is unaffected)
/// shrinks this to one page so the induced-gap test (Task 7,
/// `scripts/verify-induced-gaps.sh`) can force ring-buffer loss
/// deliberately with a high call rate.
#[cfg(not(feature = "small-ring"))]
pub const RING_BYTES: u32 = 32 * 1024 * 1024;
#[cfg(feature = "small-ring")]
pub const RING_BYTES: u32 = 4096;

/// EVENTS capacity for a capture whose journal (Joint key-operations)
/// lane is active, sized at load; every other capture keeps
/// [`RING_BYTES`]. A journaled call writes a 224 B START and a 632 B END
/// (648 B with `--key-sizes`, when the length trailer rides along),
/// so 4 MiB holds about 0.45 s at 10,000 calls/s, less than one large
/// quantum's seal; 16 MiB holds about 1.9 s and 32 MiB about 3.9 s. Since
/// the default ring grew to 32 MiB this equals [`RING_BYTES`] (never
/// smaller), so the lane adds no locked kernel memory over the default.
pub const JOINT_RING_BYTES: u32 = 32 * 1024 * 1024;
const _: () = assert!(JOINT_RING_BYTES.is_power_of_two() && JOINT_RING_BYTES >= RING_BYTES);

/// Maximum template attributes captured per event.
pub const MAX_ATTRS: usize = 8;

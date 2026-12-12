//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, private parsing of cgroup-v2 membership paths into display-only hints.
//!
//! Port of the membership-parser subset of `src/caller_metadata.rs` at base
//! `656260c35` (what `src/process/cgroup_context.rs` observes through the
//! endpoint engine). Performs no I/O. See `DIFFS.md` for the subset boundary.

#![forbid(unsafe_code)]

/// Maximum complete cgroup-file size accepted by the parser.
pub const MAX_CGROUP_BYTES: usize = 16 * 1024;
/// Maximum number of complete membership rows accepted.
pub const MAX_CGROUP_ROWS: usize = 32;
/// Maximum path components accepted in a unified membership path.
pub const MAX_PATH_COMPONENTS: usize = 64;
/// Maximum bytes in one path component.
pub const MAX_COMPONENT_BYTES: usize = 255;

/// Result of parsing one complete `/proc/<pid>/cgroup` snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CgroupMembership {
    pub status: ParseStatus,
    pub reason: Option<ParseReason>,
    pub container: Option<ContainerHint>,
    pub pod: Option<PodHint>,
}

/// A finite parse outcome. `Unrecognized` means a valid v2 membership whose
/// path does not match a supported workload grammar; it does not mean outside a
/// container or pod.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseStatus {
    Recognized,
    Unrecognized,
    Refused,
}

/// Finite reasons for refusing or failing to recognize cgroup metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseReason {
    ByteLimit,
    RowLimit,
    ComponentLimit,
    ComponentTooLong,
    Malformed,
    MalformedEscape,
    HierarchyUnsupported,
    MembershipAmbiguous,
    Unrecognized,
    AmbiguousPattern,
}

/// Fixed-size, canonical lowercase 64-character container ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContainerId([u8; 64]);

impl ContainerId {
    pub fn as_str(&self) -> &str {
        // Construction accepts only ASCII hexadecimal bytes.
        std::str::from_utf8(&self.0).expect("container id is ASCII")
    }
}

/// Fixed-size, canonical lowercase 36-character pod UID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PodUid([u8; 36]);

impl PodUid {
    pub fn as_str(&self) -> &str {
        // Construction accepts only ASCII hexadecimal bytes and separators.
        std::str::from_utf8(&self.0).expect("pod UID is ASCII")
    }
}

/// Finite runtime inference from an exact cgroup component grammar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeHint {
    Unknown,
    Docker,
    Containerd,
    CriO,
}

/// Lexical hints always carry this provenance and are never runtime verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HintSource {
    CgroupPathPattern,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContainerHint {
    pub id: ContainerId,
    pub runtime: RuntimeHint,
    pub source: HintSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PodHint {
    pub uid: PodUid,
    pub source: HintSource,
}

/// Parse complete cgroup membership bytes without retaining or exposing paths.
/// The caller must use a bounded read with a 16 KiB + 1 probe so a truncated
/// prefix cannot be mistaken for the whole file.
pub fn parse_cgroup_membership(_input: &[u8]) -> CgroupMembership {
    todo!("membership port lands with the implementation commit")
}

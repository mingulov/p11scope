//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// Initial outer-directory bound for the segment experiment: the outer map
/// capacity is a pre-creation choice, and raising this needs the live
/// directory-exhaustion cell, not an assumption.
pub const MAX_SEGMENTS: u32 = 16;

/// Inner-map kind. Compatible inners share kind plus key/value shape; the
/// kernel checks shape, not per-segment `max_entries`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerMapKind {
    PerCpuArray,
    Hash,
}

/// Compatible inner-map shape for one appended endpoint segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentSpec {
    pub kind: InnerMapKind,
    pub key_bytes: u32,
    pub value_bytes: u32,
    pub max_entries: u32,
}

impl SegmentSpec {
    pub fn compatible_with(self, other: SegmentSpec) -> bool {
        self.kind == other.kind
            && self.key_bytes == other.key_bytes
            && self.value_bytes == other.value_bytes
    }
}

/// Segment-directory refusal. Always names the resource.
#[derive(Debug, PartialEq, Eq)]
pub enum SegmentError {
    DirectoryFull { cap: u32 },
    IncompatibleSpec,
    EmptySegment,
    LengthOverflow,
    UnknownEndpoint { endpoint: u64 },
}

impl std::fmt::Display for SegmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectoryFull { cap } => {
                write!(
                    f,
                    "segment directory exhausted: no room beyond {cap} segments"
                )
            }
            Self::IncompatibleSpec => {
                f.write_str("segment directory: inner map shape differs from the directory spec")
            }
            Self::EmptySegment => {
                f.write_str("segment directory: appended segment must be non-empty")
            }
            Self::LengthOverflow => {
                f.write_str("segment directory: endpoint base plus length overflowed")
            }
            Self::UnknownEndpoint { endpoint } => {
                write!(f, "segment directory: endpoint {endpoint} is in no segment")
            }
        }
    }
}

impl std::error::Error for SegmentError {}

pub(super) struct AppendedSegment {
    pub(super) base: u64,
    pub(super) len: u32,
    pub(super) value_bytes: u64,
}

/// Static per-operation cost of the directory layout: outer plus inner
/// lookups, FDs, per-CPU payload bytes and link pairs, plus the static
/// allocation/publication counts (one inner creation and one outer-map
/// publication per appended segment). A sizing model like [`StorageModel`],
/// not a live kernel measurement: lookup latency, allocation timing and
/// publication syscall deltas stay live-only under controller cell L-T7-9.
pub struct SegmentCost {
    pub outer_lookups_per_op: u32,
    pub inner_lookups_per_op: u32,
    pub fds: u64,
    pub per_cpu_payload_bytes: u64,
    pub link_pairs: u64,
    pub inner_creations: u64,
    pub outer_publications: u64,
}

/// Appended endpoint segments in an outer directory. Segments only append:
/// existing observations never migrate, and no live segment is replaced.
/// Routing resolves a capture-local endpoint ID to its `(segment, index)`.
pub struct SegmentDirectory {
    pub(super) cap: u32,
    pub(super) spec: Option<SegmentSpec>,
    pub(super) segments: Vec<AppendedSegment>,
    pub(super) next_base: u64,
}

impl SegmentDirectory {
    pub fn new(cap: u32) -> Result<Self, String> {
        if cap == 0 || cap > MAX_SEGMENTS {
            return Err(format!(
                "segment directory cap {cap} must be within 1..={MAX_SEGMENTS}"
            ));
        }
        Ok(Self {
            cap,
            spec: None,
            segments: Vec::new(),
            next_base: 0,
        })
    }

    pub fn append(&mut self, spec: SegmentSpec, len: u32) -> Result<u32, SegmentError> {
        if self.segments.len() >= self.cap as usize {
            return Err(SegmentError::DirectoryFull { cap: self.cap });
        }
        if len == 0 {
            return Err(SegmentError::EmptySegment);
        }
        if let Some(first) = self.spec
            && !first.compatible_with(spec)
        {
            return Err(SegmentError::IncompatibleSpec);
        }
        let base = self.next_base;
        self.next_base = base
            .checked_add(u64::from(len))
            .ok_or(SegmentError::LengthOverflow)?;
        let id = self.segments.len() as u32;
        self.segments.push(AppendedSegment {
            base,
            len,
            value_bytes: u64::from(spec.value_bytes),
        });
        if self.spec.is_none() {
            self.spec = Some(spec);
        }
        Ok(id)
    }

    pub fn resolve(&self, endpoint: u64) -> Option<(u32, u32)> {
        for (id, segment) in self.segments.iter().enumerate() {
            let end = segment.base + u64::from(segment.len);
            if endpoint >= segment.base && endpoint < end {
                let index = u32::try_from(endpoint - segment.base)
                    .expect("segment-relative index fits its u32 length");
                return Some((id as u32, index));
            }
        }
        None
    }

    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    pub fn total_endpoints(&self) -> u64 {
        self.next_base
    }

    /// Cross-segment operation identity: the operation must name exactly the
    /// segments it touches, and every endpoint must resolve.
    pub fn check_cross_segment(&self, endpoints: &[u64]) -> Result<Vec<u32>, SegmentError> {
        let mut touched = BTreeSet::new();
        for endpoint in endpoints {
            let Some((segment, _)) = self.resolve(*endpoint) else {
                return Err(SegmentError::UnknownEndpoint {
                    endpoint: *endpoint,
                });
            };
            touched.insert(segment);
        }
        Ok(touched.into_iter().collect())
    }

    pub fn cost(&self, cpus: u32) -> SegmentCost {
        let payload: u64 = self
            .segments
            .iter()
            .map(|segment| u64::from(segment.len) * segment.value_bytes)
            .sum();
        SegmentCost {
            outer_lookups_per_op: 1,
            inner_lookups_per_op: 1,
            fds: 1 + self.segments.len() as u64,
            per_cpu_payload_bytes: payload.saturating_mul(u64::from(cpus)),
            link_pairs: self.next_base,
            inner_creations: self.segments.len() as u64,
            outer_publications: self.segments.len() as u64,
        }
    }
}

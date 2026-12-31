//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the report says of the file that a function is in.
#![expect(clippy::disallowed_fields, reason = "the derive writes the numbers")]

/// The pinned object a slot attaches into, identified exactly as
/// `discovery[].objects[]` identifies it. File facts only. The device and inode
/// are for the output: a file goes on under other numbers when a container ends,
/// so two of these are equal by identity and digest.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TargetObject {
    pub dev: (u64, u64),
    pub ino: u64,
    pub sha256: Option<String>,
    #[serde(skip)]
    pub identity: crate::discovery::identity::KernelFileIdentity,
}

impl PartialEq for TargetObject {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity && self.sha256 == other.sha256
    }
}

impl Eq for TargetObject {}

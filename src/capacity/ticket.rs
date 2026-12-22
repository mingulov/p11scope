//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// The lifetime bound of the identity-ticket namespace that the loaders
/// publish. The namespace is u64 end to end (native `cookie_for`,
/// `ImageIdentity.task_cookie`, `COOKIE_CTL`), with cookie 0 reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TicketPolicy {
    pub(super) limit: u64,
}

impl TicketPolicy {
    /// The reviewed live policy: the production ticket budget
    /// (`IMAGE_IDENTITY_TICKET_LIMIT`, 262,144).
    pub const fn v2() -> Self {
        Self {
            limit: IMAGE_IDENTITY_TICKET_LIMIT,
        }
    }

    /// The exact `COOKIE_CTL` image this policy publishes at load: the limit
    /// with every counter at zero. Pure loader seam; the loader calls this
    /// instead of spelling the constant, so a policy migration is one call
    /// site plus the native/config review.
    pub fn control_image(self) -> p11scope_ebpf_common::ImageIdentityControl {
        p11scope_ebpf_common::ImageIdentityControl {
            limit: self.limit,
            ..Default::default()
        }
    }
}

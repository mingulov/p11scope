//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/native_binding.rs
//!
//! The native identity seam and its implementations.

use super::*;

/// Where native identity comes from: the owner lane's expected image (the
/// `ImageGuard` contract; `None` everywhere in production) and the cookie
/// queries the binder makes through a caller's retained pin.
pub(crate) trait NativeIdentity<Pin> {
    /// Expected image identity for the native owner lane, or `None` (the
    /// scan lane). A cookie-only capture query never supplies this: the
    /// full expected image comes only from a settled binder association.
    fn owner_image(&mut self, pid: u32) -> Option<BoundImage>;
    /// The `domain` object's ticket for the process `pin` holds. A source
    /// without that domain answers `Unavailable`.
    fn query_cookie(&mut self, domain: NativeDomainId, pin: &Pin) -> CookieQuery;
}

/// The scan lane: no native identity of any kind.
pub(crate) struct ScanOnlyIdentity;

impl<Pin> NativeIdentity<Pin> for ScanOnlyIdentity {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, _: NativeDomainId, _: &Pin) -> CookieQuery {
        CookieQuery::Unavailable("no native capture runs".into())
    }
}

/// Test seam: the owner lane's scripted exact images, no cookie queries.
/// Scenes share one stable domain per `expected` helper; minting a fresh
/// domain inside every call would break equality for the wrong reason.
#[cfg(test)]
pub(crate) struct OwnerImages(pub fn(u32) -> Option<BoundImage>);

#[cfg(test)]
impl<Pin> NativeIdentity<Pin> for OwnerImages {
    fn owner_image(&mut self, pid: u32) -> Option<BoundImage> {
        (self.0)(pid)
    }

    fn query_cookie(&mut self, _: NativeDomainId, _: &Pin) -> CookieQuery {
        CookieQuery::Unavailable("scripted owner images only".into())
    }
}

// The capture-facade impls below are C5's; newer compilers see them unused.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn foreign_domain() -> CookieQuery {
    CookieQuery::Unavailable("the cookie query names another native domain".into())
}

impl NativeIdentity<PidPin> for InventoryCapture {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        if domain == self.domain() {
            InventoryCapture::query_cookie(self, pin)
        } else {
            foreign_domain()
        }
    }
}

impl NativeIdentity<PidPin> for RetiringCapture {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        if domain == self.domain() {
            RetiringCapture::query_cookie(self, pin)
        } else {
            foreign_domain()
        }
    }
}

impl NativeIdentity<PidPin> for RetiredCapture {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &PidPin) -> CookieQuery {
        if domain == self.domain() {
            RetiredCapture::query_cookie(self, pin)
        } else {
            foreign_domain()
        }
    }
}

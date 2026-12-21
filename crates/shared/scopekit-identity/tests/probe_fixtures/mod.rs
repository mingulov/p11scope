//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Oracle shapes and scripted probe for the file-probe differential
//! tests. Lives in its own module (not in `differential_file_probe.rs`)
//! so the verbatim free-function oracle copies keep whole-item
//! resolution: the trait declarations and their implementations below
//! would otherwise collide with the free-function copies in a
//! file-wide `fn` search. Nothing here is a mirror row (trait shapes
//! and test fakes); the mirrored copies live in the probe test file,
//! which re-exports these shapes under its `oracle` module.

use crate::oracle::{
    ObjectKey, fd_fstatfs_type, fd_is_on_btrfs, fd_is_on_overlayfs, kernel_maps_key_for,
};
use p11scope_manifest::identity::{BTRFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC};
use scopekit_identity::file::keys::MapsFileKey;
use scopekit_identity::file::probe::SelfMappingProbe as CrateProbe;

/// Copy of `ProbeBudget` (`crates/shared/scopekit-credit/src/probe.rs:19`).
/// Supporting shape (trait declarations have no bodies to mirror).
pub trait ProbeBudget {
    fn probe_expired(&mut self) -> bool;
    fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize;
    fn probe_spend(&mut self) -> bool;
    fn probe_record_io(&mut self, bytes: usize);
}

/// Copy of `UnboundedProbeBudget`
/// (`crates/shared/scopekit-credit/src/probe.rs:34`). Supporting shape.
pub struct UnboundedProbeBudget;

impl ProbeBudget for UnboundedProbeBudget {
    fn probe_expired(&mut self) -> bool {
        false
    }

    fn probe_allowed_io(&mut self, _operation_bytes: u64, wanted: usize) -> usize {
        wanted
    }

    fn probe_spend(&mut self) -> bool {
        true
    }

    fn probe_record_io(&mut self, _bytes: usize) {}
}

/// Copy of `SelfMappingProbe` (`crates/manifest/src/identity.rs:1123`).
/// Supporting shape. The key type is the test file's oracle `ObjectKey`,
/// re-imported here to keep the signatures verbatim.
pub trait SelfMappingProbe {
    fn fd_is_on_overlayfs(&self, file: &std::fs::File) -> bool;
    fn fd_is_on_btrfs(&self, file: &std::fs::File) -> bool;
    fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        Ok(self.fd_is_on_overlayfs(file))
    }
    fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        Ok(self.fd_is_on_btrfs(file))
    }
    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey>;
}

/// Copy of `KernelSelfMappingProbe`
/// (`crates/manifest/src/identity.rs:1155`). Supporting shape: delegates
/// to the test file's verbatim free-function copies.
pub struct KernelSelfMappingProbe;

impl SelfMappingProbe for KernelSelfMappingProbe {
    fn fd_is_on_overlayfs(&self, file: &std::fs::File) -> bool {
        fd_is_on_overlayfs(file)
    }

    fn fd_is_on_btrfs(&self, file: &std::fs::File) -> bool {
        fd_is_on_btrfs(file)
    }

    fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        fd_fstatfs_type(file).map(|magic| magic == OVERLAYFS_SUPER_MAGIC)
    }

    fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        fd_fstatfs_type(file).map(|magic| magic & 0xffff_ffff == BTRFS_SUPER_MAGIC)
    }

    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey> {
        kernel_maps_key_for(file, budget)
    }
}

/// Test-seam budget carrier for the `unresolved_fd_matches_maps`
/// copy: the real `BudgetAdapter` delegates to the observer's
/// `CaptureWorkBudget` (an app type), so the oracle adapts an
/// unbounded budget instead. Supporting shape, not verbatim.
pub struct CaptureWorkBudget;

/// Test-seam adapter with unbounded answers. Supporting shape.
/// The field exists so the verbatim `unresolved_fd_matches_maps`
/// copy compiles; the stub answers never read it.
#[allow(dead_code)]
pub struct BudgetAdapter<'a>(pub &'a mut CaptureWorkBudget);

impl ProbeBudget for BudgetAdapter<'_> {
    fn probe_expired(&mut self) -> bool {
        false
    }
    fn probe_allowed_io(&mut self, _operation_bytes: u64, wanted: usize) -> usize {
        wanted
    }
    fn probe_spend(&mut self) -> bool {
        true
    }
    fn probe_record_io(&mut self, _bytes: usize) {}
}

/// A scripted probe answering the filesystem questions and the render
/// from fields, counting consultations. Implements both the crate
/// trait and the oracle trait so each differential case drives both
/// sides with separately counted instances.
pub struct FakeProbe {
    overlay: bool,
    btrfs: bool,
    key: Option<MapsFileKey>,
    fs_calls: std::cell::Cell<u32>,
    render_calls: std::cell::Cell<u32>,
}

impl FakeProbe {
    /// Script the filesystem answers and the rendered key.
    pub fn new(overlay: bool, btrfs: bool, key: Option<MapsFileKey>) -> Self {
        Self {
            overlay,
            btrfs,
            key,
            fs_calls: std::cell::Cell::new(0),
            render_calls: std::cell::Cell::new(0),
        }
    }

    /// Consultation counts: filesystem questions, renders.
    pub fn counts(&self) -> (u32, u32) {
        (self.fs_calls.get(), self.render_calls.get())
    }
}

impl CrateProbe for FakeProbe {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        self.fs_calls.set(self.fs_calls.get() + 1);
        self.overlay
    }

    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        self.fs_calls.set(self.fs_calls.get() + 1);
        self.btrfs
    }

    fn kernel_maps_key(
        &self,
        _file: &std::fs::File,
        _budget: &mut dyn scopekit_identity::file::probe::ProbeBudget,
    ) -> Option<MapsFileKey> {
        self.render_calls.set(self.render_calls.get() + 1);
        self.key
    }
}

impl SelfMappingProbe for FakeProbe {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        self.fs_calls.set(self.fs_calls.get() + 1);
        self.overlay
    }

    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        self.fs_calls.set(self.fs_calls.get() + 1);
        self.btrfs
    }

    fn kernel_maps_key(
        &self,
        _file: &std::fs::File,
        _budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey> {
        self.render_calls.set(self.render_calls.get() + 1);
        self.key.map(|key| ObjectKey {
            device: crate::oracle::Device {
                major: key.dev.major,
                minor: key.dev.minor,
            },
            inode: key.ino,
        })
    }
}

/// A probe whose plain answers say "not on that filesystem" while the
/// checked answers report the failed `fstatfs`: the shape the fix keeps
/// apart. Implements the crate trait and the oracle (verbatim owner)
/// trait with the same script.
pub struct ErrProbe;

impl CrateProbe for ErrProbe {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        false
    }
    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        false
    }
    fn fd_is_on_overlayfs_checked(&self, _file: &std::fs::File) -> Result<bool, String> {
        Err("scripted overlay failure".to_string())
    }
    fn fd_is_on_btrfs_checked(&self, _file: &std::fs::File) -> Result<bool, String> {
        Err("scripted btrfs failure".to_string())
    }
    fn kernel_maps_key(
        &self,
        _file: &std::fs::File,
        _budget: &mut dyn scopekit_identity::file::probe::ProbeBudget,
    ) -> Option<MapsFileKey> {
        None
    }
}

impl SelfMappingProbe for ErrProbe {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        false
    }
    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        false
    }
    fn fd_is_on_overlayfs_checked(&self, _file: &std::fs::File) -> Result<bool, String> {
        Err("scripted overlay failure".to_string())
    }
    fn fd_is_on_btrfs_checked(&self, _file: &std::fs::File) -> Result<bool, String> {
        Err("scripted btrfs failure".to_string())
    }
    fn kernel_maps_key(
        &self,
        _file: &std::fs::File,
        _budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey> {
        None
    }
}

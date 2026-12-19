//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Object checks that charge the shared cgroup collection work.

use super::*;

pub(super) struct ControlledObjectChecks<'a> {
    pub(super) checks: &'a dyn ObjectChecks,
    pub(super) work: &'a SharedCollectionWork,
}
impl ObjectChecks for ControlledObjectChecks<'_> {
    fn nonunique_inodes(&self, object: PinnedObjectId) -> Result<Option<&'static str>, String> {
        if !self.work.charge(2) {
            return Err("cgroup object check interrupted".into());
        }
        self.checks.nonunique_inodes(object)
    }
    fn unchanged(&self, object: PinnedObjectId) -> Result<bool, String> {
        if !self.work.charge(2) {
            return Err("cgroup object check interrupted".into());
        }
        self.checks.unchanged(object)
    }
    fn mapped_identity(
        &self,
        object: PinnedObjectId,
    ) -> Result<crate::discovery::identity::MappedFile, String> {
        if !self.work.charge(4) {
            return Err("cgroup object check interrupted".into());
        }
        self.checks.mapped_identity(object)
    }
}

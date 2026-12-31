//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/process/view_filesystem.rs

use super::*;
use std::os::unix::fs::OpenOptionsExt as _;

impl<'a> ViewFilesystem<'a> {
    pub(crate) fn open(pin: &'a PidPin, work: &mut CaptureWorkBudget) -> Result<Self, String> {
        Self::open_required(pin, false, work)
    }

    pub(crate) fn open_required(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
    ) -> Result<Self, String> {
        let deadline = cold_filesystem_deadline(work);
        Self::open_before(pin, require_cold, work, deadline, || {})
    }

    pub(crate) fn open_for_view(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
        observed_z: impl FnOnce(),
    ) -> Result<Self, String> {
        let deadline = cold_filesystem_deadline(work);
        Self::open_before(pin, require_cold, work, deadline, observed_z)
    }

    pub(super) fn open_before(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
        deadline: Instant,
        observed_z: impl FnOnce(),
    ) -> Result<Self, String> {
        Self::open_before_with_namespace(
            pin,
            require_cold,
            work,
            deadline,
            observed_z,
            mount_namespace_id_io,
        )
    }

    pub(super) fn open_before_with_namespace(
        pin: &'a PidPin,
        require_cold: bool,
        work: &mut CaptureWorkBudget,
        deadline: Instant,
        observed_z: impl FnOnce(),
        namespace: impl FnOnce(u32) -> io::Result<MountNamespaceId>,
    ) -> Result<Self, String> {
        let deadline = deadline.min(cold_filesystem_deadline(work));
        spend(work, deadline, 1)?;
        if !require_cold {
            match namespace(pin.pid()) {
                Ok(namespace) => {
                    if pin.original_exited()? {
                        return Err(
                            "original process exited while its filesystem was identified".into(),
                        );
                    }
                    return Ok(Self {
                        pin,
                        namespace,
                        cold: None,
                    });
                }
                // A departed leader loses its namespace link while real
                // survivors may retain the filesystem. A denied lookup is
                // unknown, never evidence that this cold path applies.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
                        crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
                    }
                    return Err(format!("cannot identify process mount namespace: {error}"));
                }
            }
        }
        spend(work, deadline, 3)?;
        let original = pin.open_proc_dir()?;
        let leader = task_at(original.directory(), c"stat", work, deadline)?;
        if Some(leader.start_time()) != pin.start_time() || leader.state() != b'Z' {
            return Err("cold process filesystem requires the original leader at Z".into());
        }
        // A later refusal stays unknown, but cannot erase this one-way
        // boundary and let an EXEC successor renew the old view.
        observed_z();
        let mut members = Vec::new();
        for tid in task_ids(&original, work, deadline)? {
            let relative = std::ffi::CString::new(format!("task/{tid}")).unwrap();
            let before = task_at(
                original.directory(),
                &std::ffi::CString::new(format!("task/{tid}/stat")).unwrap(),
                work,
                deadline,
            )?;
            if !before.live_nonexiting() {
                return Err(
                    "cold process task census contains an unproven or exiting member".into(),
                );
            }
            spend(work, deadline, 1)?;
            let directory = relative_proc_open(original.directory(), &relative)?;
            let after = task_at(directory.as_fd(), c"stat", work, deadline)?;
            if before.start_time() != after.start_time() || !after.live_nonexiting() {
                return Err("cold process member changed during directory acquisition".into());
            }
            members.push(Member {
                directory,
                tid,
                birth: after.start_time(),
            });
        }
        let filesystem = filesystem_at(&members[0], work, deadline)?;
        let cold = ColdFilesystem {
            original,
            members,
            filesystem,
            deadline,
        };
        cold.validate(work)?;
        Ok(Self {
            pin,
            namespace: cold.filesystem.namespace_id,
            cold: Some(cold),
        })
    }

    pub(crate) fn namespace(&self) -> MountNamespaceId {
        self.namespace
    }

    pub(crate) fn is_cold(&self) -> bool {
        self.cold.is_some()
    }

    pub(crate) fn validate(&self, work: &mut CaptureWorkBudget) -> Result<(), String> {
        match &self.cold {
            Some(cold) => cold.validate(work),
            None => {
                spend(work, cold_filesystem_deadline(work), 1)?;
                if self.pin.original_exited()? {
                    return Err("original process exited during filesystem access".into());
                }
                ensure_same_mount_namespace(self.namespace, mount_namespace_id(self.pin.pid())?)
            }
        }
    }

    pub(super) fn owned_path(&self, name: &str) -> PathBuf {
        match &self.cold {
            Some(cold) => fd_path(cold.members[0].directory.as_fd(), name),
            None => PathBuf::from(format!("/proc/{}/{name}", self.pin.pid())),
        }
    }

    pub(crate) fn open_maps(&self) -> std::io::Result<std::fs::File> {
        std::fs::File::open(self.owned_path("maps"))
    }

    pub(crate) fn open_memory(&self) -> std::io::Result<std::fs::File> {
        std::fs::File::open(self.owned_path("mem"))
    }

    pub(crate) fn open_executable(&self) -> std::io::Result<std::fs::File> {
        std::fs::File::open(self.owned_path("exe"))
    }

    pub(crate) fn open_mountinfo(&self) -> std::io::Result<std::fs::File> {
        #[cfg(test)]
        if let Some(path) = PINNED_MOUNTINFO.with(|slot| slot.borrow().clone()) {
            return std::fs::File::open(path);
        }
        std::fs::File::open(self.owned_path("mountinfo"))
    }

    pub(crate) fn mapped_file_reading(
        &self,
        start: u64,
        end: u64,
        work: &mut CaptureWorkBudget,
    ) -> std::io::Result<scopekit_identity::file::reading::FileReading> {
        if start >= end || start & 4095 != 0 || end & 4095 != 0 {
            return Err(io::Error::other("invalid retained mapped range"));
        }
        let Some(cold) = &self.cold else {
            return scopekit_identity::file::reading::read_path(
                &self.owned_path(&format!("map_files/{start:x}-{end:x}")),
            );
        };
        let member = &cold.members[0];
        let prove =
            |directory: BorrowedFd<'_>, work: &mut CaptureWorkBudget| -> Result<(), String> {
                let stat = task_at(directory, c"stat", work, cold.deadline)?;
                let status = text_at(directory, c"status", STATUS_LIMIT, work, cold.deadline)?;
                let tgid = status_tgid(&status).ok();
                if stat.start_time() != member.birth
                    || !stat.live_nonexiting()
                    || tgid != Some(self.pin.pid())
                {
                    return Err(
                        "TID proc directory does not prove the retained live group member".into(),
                    );
                }
                Ok(())
            };
        spend(work, cold.deadline, 1).map_err(io::Error::other)?;
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/{}", member.tid))?;
        prove(directory.as_fd(), work).map_err(io::Error::other)?;
        let reading = scopekit_identity::file::reading::read_path(&fd_path(
            directory.as_fd(),
            &format!("map_files/{start:x}-{end:x}"),
        ));
        prove(directory.as_fd(), work).map_err(io::Error::other)?;
        reading
    }

    pub(crate) fn open_rooted_detailed(
        &self,
        path: &Path,
    ) -> Result<std::fs::File, RootedOpenError> {
        let pinned = self.pin_rooted_regular_detailed(path)?;
        reopen_pinned_regular(&pinned)
    }

    pub(crate) fn open_rooted_object_detailed(
        &self,
        path: &Path,
    ) -> Result<std::fs::File, RootedOpenError> {
        self.open_rooted_detailed(path)
    }

    /// Open a mapping-rendered path for a scan, pin or loader read: the
    /// target root first, then — only when the target root is foreign but
    /// shares the observer's mount namespace (a chroot: maps paths render
    /// host-absolute to this observer, so they miss under
    /// `/proc/<pid>/root`) — the observer root. The retry proves nothing by
    /// itself: every caller still runs its like-for-like identity guard
    /// (mountinfo resolution, the self-mapping probe, `mapped_file_guard`)
    /// over the opened file, which refuses a same-path different file. A
    /// foreign mount namespace (containers) never retries: the host path may
    /// name another filesystem entirely, and only the target root can open
    /// it. On total failure the original target-root reason is preserved.
    pub(crate) fn open_mapped(&self, path: &Path) -> Result<std::fs::File, MappedOpenError> {
        match self.open_rooted_detailed(path) {
            Ok(file) => Ok(file),
            Err(failure) => self.open_mapped_fallback(path, failure),
        }
    }

    /// [`open_mapped`](Self::open_mapped) for mapped objects (v0.8.0: at
    /// any size; the retired size cap's entry names stay put).
    pub(crate) fn open_mapped_object(&self, path: &Path) -> Result<std::fs::File, MappedOpenError> {
        match self.open_rooted_object_detailed(path) {
            Ok(file) => Ok(file),
            Err(failure) => self.open_mapped_fallback(path, failure),
        }
    }

    pub(super) fn open_mapped_fallback(
        &self,
        path: &Path,
        failure: RootedOpenError,
    ) -> Result<std::fs::File, MappedOpenError> {
        let target = self.target_root_identity();
        let observer = observer_root_identity();
        let observer_ns = observer_mount_namespace().ok();
        let foreign = match (target, observer) {
            (Some(target), Some(observer)) if target != observer => {
                Some(self.target_root_display())
            }
            _ => None,
        };
        let namespace_id = |ns: MountNamespaceId| NamespaceId(ns.device, ns.inode);
        let allowed = fallback_allowed(
            &failure,
            target,
            observer,
            namespace_id(self.namespace),
            observer_ns.map(namespace_id),
        );
        if !allowed {
            return Err(MappedOpenError {
                reason: failure.reason().to_owned(),
                foreign_target_root: foreign,
                errno: failure.errno(),
            });
        }
        match open_host_regular(path) {
            Ok(file) => Ok(file),
            Err(fallback_reason) => Err(MappedOpenError {
                reason: format!(
                    "{} (host-root fallback: {fallback_reason})",
                    failure.reason()
                ),
                foreign_target_root: foreign,
                errno: failure.errno(),
            }),
        }
    }

    /// The target root's `(device, inode)` identity: the retained root for a
    /// cold view, a fresh stat of `/proc/<pid>/root` for a warm one. `None`
    /// when it cannot be stated (fail closed: no fallback).
    pub(super) fn target_root_identity(&self) -> Option<(u64, u64)> {
        match &self.cold {
            Some(cold) => Some((
                cold.filesystem.root_id.device,
                cold.filesystem.root_id.inode,
            )),
            None => std::fs::metadata(self.owned_path("root"))
                .ok()
                .map(|metadata| (metadata.dev(), metadata.ino())),
        }
    }

    /// Best-effort display of the target root for gap reasons. Read at most
    /// once per failed open, only when the root is already known foreign.
    /// An unreadable link reads `unreadable: …`; the suffix wrapper
    /// supplies the rest, so the shape never doubles.
    pub(super) fn target_root_display(&self) -> String {
        std::fs::read_link(self.owned_path("root")).map_or_else(
            |error| format!("unreadable: {error}"),
            |link| link.display().to_string(),
        )
    }

    pub(super) fn pin_rooted_regular_detailed(
        &self,
        path: &Path,
    ) -> Result<std::fs::File, RootedOpenError> {
        let ordinary_root;
        let root = match &self.cold {
            Some(cold) => &cold.filesystem.root,
            None => {
                ordinary_root = scopekit_heldfile::hold_unopened(&self.owned_path("root"), 0)
                    .map_err(RootedOpenError::root_handle)?;
                &ordinary_root
            }
        };
        pin_rooted_regular(root, path)
    }
}

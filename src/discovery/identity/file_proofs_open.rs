//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

/// The `/proc/<pid>/maps`-comparable identity of one object reached through a
/// retained process view. Live loader arming finds the executable and its
/// PT_INTERP by matching this against `ObjectKey::of(mapping)`, so it has to be
/// the representation maps itself renders: `st_dev` is the btrfs subvolume's
/// anonymous device and never equals the mount device in maps, which leaves the
/// loader unbindable on such a rootfs.
pub fn open_view_object(
    view: &ProcessView,
    path: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<(std::fs::File, ObjectKey), String> {
    open_view_object_cached(view, path, &mut MountTableCache::default(), budget)
}

/// [`open_view_object`] over a mount table `mounts` reads once per view.
pub(crate) fn open_view_object_cached(
    view: &ProcessView,
    path: &Path,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<(std::fs::File, ObjectKey), String> {
    open_view_object_with(
        view,
        |_: &crate::process::ViewFilesystem<'_>| open_regular(path).map_err(String::from),
        mounts,
        budget,
    )
}

pub(crate) fn open_view_rooted_object_cached(
    view: &ProcessView,
    path: &Path,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<(std::fs::File, ObjectKey), String> {
    open_view_object_with(
        view,
        |filesystem| {
            filesystem
                .open_mapped(path)
                .map_err(|failure| failure.reason)
        },
        mounts,
        budget,
    )
}

pub(crate) fn open_view_executable_cached(
    view: &ProcessView,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<(std::fs::File, ObjectKey), String> {
    open_view_object_with(
        view,
        |filesystem| {
            filesystem
                .open_executable()
                .map_err(|error| error.to_string())
        },
        mounts,
        budget,
    )
}

pub(super) fn open_view_object_with(
    view: &ProcessView,
    open: impl FnOnce(&crate::process::ViewFilesystem<'_>) -> Result<std::fs::File, String>,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<(std::fs::File, ObjectKey), String> {
    let (file, mountinfo) = view.open_then_cached_mountinfo(open, mounts, budget)?;
    let first = identity_of_in_mountinfo(&file, mountinfo, budget);
    let key = object_key(identity_in_cached_table(
        view, &file, first, mounts, budget,
    )?);
    Ok((file, key))
}

pub fn view_object_key(
    view: &ProcessView,
    path: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<ObjectKey, String> {
    Ok(open_view_object(view, path, budget)?.1)
}

/// The cached-table form of the rule above: a missing mount row still forces
/// exactly one fresh read of the table, under the same retained view checks.
/// When the row stays missing and the view shares the observer's mount
/// namespace, one observer-table retry follows: a chrooted view's table is
/// root-filtered by the kernel, so a host fallback fd's mount is
/// systematically absent from it (not churn). A foreign namespace never takes
/// this path: mount IDs number different mounts there.
pub(super) fn identity_in_cached_table(
    view: &ProcessView,
    file: &std::fs::File,
    first: Result<MappingFileKey, String>,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<MappingFileKey, String> {
    let retried = reread_on_missing_mount(first, file, budget, |budget| {
        mounts.invalidate();
        Ok(view
            .open_then_cached_mountinfo(|_| Ok(()), mounts, budget)?
            .1
            .to_owned())
    });
    if !matches!(&retried, Err(error) if is_missing_mount_id_error(error)) {
        return retried;
    }
    if !shared_namespace_with_observer(view) {
        return retried;
    }
    let table = std::fs::File::open("/proc/self/mountinfo")
        .ok()
        .and_then(|table| read_mountinfo(table, budget).ok());
    let Some(table) = table else {
        return retried;
    };
    match identity_of_in_mountinfo(file, &table, budget) {
        Ok(key) => Ok(key),
        Err(_) => retried,
    }
}

/// Whether `view` shares the observer's mount namespace: the only case in
/// which the observer table numbers the same mounts as the view's table.
/// Reads the observer side fresh (one stat, failure path only); any failure
/// refuses the observer-table retry.
pub(super) fn shared_namespace_with_observer(view: &ProcessView) -> bool {
    crate::process::observer_mount_namespace()
        .is_ok_and(|observer| observer == view.mount_namespace())
}

/// The same identity for a descriptor already retained across a pre-exec
/// barrier, which must not be reopened by path.
pub fn retained_object_key(
    view: &ProcessView,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> Result<ObjectKey, String> {
    retained_object_key_cached(view, file, &mut MountTableCache::default(), budget)
}

/// Maps identity for the retained interpreter before the owned child maps it.
/// On pre-6.8 overlayfs — and on btrfs, which splits the same way — the
/// mountinfo/fd key can differ from the key the kernel later reports for
/// the loader hook. Ask the existing bounded, read-only self-mapping
/// probe about this exact retained descriptor once; an inconclusive
/// probe cannot authorize the future mapping.
pub(crate) fn preexec_object_key(
    view: &ProcessView,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
) -> Result<ObjectKey, String> {
    preexec_object_key_with(view, file, budget, &KernelSelfMappingProbe)
}

pub(super) fn preexec_object_key_with(
    view: &ProcessView,
    file: &std::fs::File,
    budget: &mut CaptureWorkBudget,
    probe: &impl SelfMappingProbe,
) -> Result<ObjectKey, String> {
    let fd_key = retained_object_key(view, file, budget)?;
    // The plain key is only taken on two proven negatives: a failed
    // membership check never authorizes it (a file the check could
    // not place may be the split the probe exists to catch).
    let plain = matches!(probe.fd_is_on_overlayfs_checked(file), Ok(false))
        && matches!(probe.fd_is_on_btrfs_checked(file), Ok(false));
    if plain {
        return Ok(fd_key);
    }
    probe
        .kernel_maps_key(file, &mut BudgetAdapter(budget))
        .map(maps_object_key)
        .ok_or_else(|| "the retained pre-exec interpreter maps identity was unavailable".into())
}

/// [`retained_object_key`] over a mount table `mounts` reads once per view.
pub(crate) fn retained_object_key_cached(
    view: &ProcessView,
    file: &std::fs::File,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<ObjectKey, String> {
    let ((), mountinfo) = view.open_then_cached_mountinfo(|_| Ok(()), mounts, budget)?;
    let first = identity_of_in_mountinfo(file, mountinfo, budget);
    Ok(object_key(identity_in_cached_table(
        view, file, first, mounts, budget,
    )?))
}

pub(super) fn object_key(mapping: MappingFileKey) -> ObjectKey {
    ObjectKey {
        device: Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        inode: mapping.inode,
    }
}

/// The maps key a deferred learned candidate retries under: the
/// mount-resolved key the prove path files, so the retry's wait
/// check tests the same routing. Resolved from a fresh mountinfo
/// read — first stagings already prove, so retries stay free. When
/// the mount table cannot resolve the held fd, the fstat-derived
/// key: exact on ordinary filesystems, a safe miss elsewhere
/// (Btrfs subvolume devices differ from the mapped device), where
/// the retry waits exactly as before.
pub(crate) fn learned_retry_maps_key(
    file: &std::fs::File,
    dev: u64,
    ino: u64,
    budget: &mut CaptureWorkBudget,
) -> ObjectKey {
    let derived = ObjectKey {
        device: Device {
            major: u64::from(libc::major(dev)),
            minor: u64::from(libc::minor(dev)),
        },
        inode: ino,
    };
    let mountinfo = std::fs::File::open("/proc/self/mountinfo")
        .map_err(|error| format!("cannot open observer mount table: {error}"))
        .and_then(|table| read_mountinfo(table, budget).map_err(|error| error.to_string()));
    let Ok(mountinfo) = mountinfo else {
        return derived;
    };
    identity_of_manifest(file, Some(&mountinfo), budget)
        .map(object_key)
        .unwrap_or(derived)
}

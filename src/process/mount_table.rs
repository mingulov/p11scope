//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/process.rs

use super::*;

/// A resumable mount-table read parked at a pass's per-object leg (INV-2:
/// bounded per pass, resumed next pass). The open table fd is the resume
/// point (its file position) and the generation witness (`POLLPRI` once the
/// namespace's mount table changed after the open); `progress` holds the
/// bytes read so far. A changed generation discards the bytes: two
/// generations are never spliced into one table.
pub(crate) struct ParkedMountTable {
    pub(super) file: std::fs::File,
    pub(super) progress: MountinfoProgress,
    /// The held bytes' charge in the granting owner's pool, released with
    /// the slot (resume, discard or view drop).
    pub(super) _lease: ResourceLease,
}

/// What one parked slot charges its owner's pool: the held table buffer,
/// the slot itself and the allocation padding. The open table fd is held
/// too; it counts against the capture's file-descriptor reserve, which
/// samples every open fd of the observer each tick.
pub(super) fn parked_mount_table_charge(progress: &MountinfoProgress) -> usize {
    progress
        .held_bytes()
        .saturating_add(std::mem::size_of::<ParkedMountTable>())
        .saturating_add(OWNED_ALLOCATION_PADDING)
}

/// Parks one mount-table read in `slot`, charged to `parking`. A refused
/// reservation discards the read with a named gap instead of holding it
/// unpaid: the next pass restarts from byte zero.
pub(super) fn park_mount_table(
    slot: &mut Option<ParkedMountTable>,
    parking: &SemanticResourceReserver,
    file: std::fs::File,
    progress: MountinfoProgress,
) -> Result<(), String> {
    match parking.reserve(parked_mount_table_charge(&progress)) {
        Ok(lease) => {
            *slot = Some(ParkedMountTable {
                file,
                progress,
                _lease: lease,
            });
            Ok(())
        }
        Err(_) => {
            #[cfg(test)]
            MOUNTINFO_DISCARDS.with(|discards| discards.set(discards.get() + 1));
            Err(format!(
                "{} ({} bytes read so far)",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
                progress.bytes_read()
            ))
        }
    }
}

/// Reads one retained view's mount table through its parked slot: resumes a
/// parked read when its generation is unchanged (discarding and restarting
/// it otherwise), parks again at this pass's per-object leg, and returns the
/// open fd with the complete table once EOF proves it.
///
/// Parking needs the owner's grant (`parking`): only an owner that keeps
/// the view across passes grants it, and every parked slot is charged to
/// that owner's pool. Without a grant the read is one-shot within the
/// per-object leg and refuses past it with its own reason, so a view that
/// is reopened every pass never promises a resume that cannot come.
pub(super) fn read_view_mountinfo_resumable(
    pid: u32,
    parked: &std::sync::Mutex<Option<ParkedMountTable>>,
    parking: Option<&SemanticResourceReserver>,
    changed: fn(&std::fs::File) -> bool,
    budget: &mut CaptureWorkBudget,
    open: impl FnOnce() -> io::Result<std::fs::File>,
) -> Result<(std::fs::File, String), String> {
    let Some(parking) = parking else {
        return read_view_mountinfo(pid, budget, open);
    };
    let reason = |detail: &str| crate::discovery::scan::mount_table_read_reason(pid, detail);
    let mut slot = parked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let resumed = match slot.take() {
        Some(parked) if !changed(&parked.file) => Some(parked),
        Some(_) => {
            #[cfg(test)]
            MOUNTINFO_DISCARDS.with(|discards| discards.set(discards.get() + 1));
            None
        }
        None => None,
    };
    let (table, mut progress, was_resumed) = match resumed {
        Some(parked) => (parked.file, parked.progress, true),
        None => {
            let table =
                open().map_err(|error| format!("cannot open pid {pid}'s mount table: {error}"))?;
            #[cfg(test)]
            MOUNTINFO_READS.with(|reads| reads.set(reads.get() + 1));
            (table, MountinfoProgress::default(), false)
        }
    };
    match read_mountinfo_resumable(&table, budget, &mut progress)
        .map_err(|error| reason(&error.to_string()))?
    {
        MountinfoStep::Complete(text) => {
            // A resumed table spans passes: prove its generation held up to
            // EOF, or discard it rather than splice two generations.
            if was_resumed && changed(&table) {
                #[cfg(test)]
                MOUNTINFO_DISCARDS.with(|discards| discards.set(discards.get() + 1));
                return Err(reason(
                    crate::discovery::scan::MOUNTINFO_GENERATION_CHANGED_REASON,
                ));
            }
            Ok((table, text))
        }
        MountinfoStep::LegReached => {
            // Count the parked work: the gap names the bytes read so far,
            // and the remainder after them is the next pass's.
            let parked_bytes = progress.bytes_read();
            park_mount_table(&mut slot, parking, table, progress)
                .map_err(|error| reason(&error))?;
            Err(reason(&format!(
                "{} ({parked_bytes} bytes read so far)",
                crate::discovery::scan::MOUNTINFO_RESUME_REASON
            )))
        }
        MountinfoStep::Stopped(stop) => {
            // A healable budget stop (deadline, I/O or work ceiling) keeps
            // the progress: re-park it under the same generation witness,
            // so the next pass resumes instead of restarting from byte
            // zero. The stop's own reason stays the gap text, so callers
            // keep classifying it as the budget wait it is.
            park_mount_table(&mut slot, parking, table, progress)
                .map_err(|error| reason(&error))?;
            Err(reason(stop.0))
        }
    }
}

/// Opens and reads one retained view's mount table, charged to `budget`. The
/// table fd is returned open: it stays pollable for later changes.
pub(crate) fn read_view_mountinfo(
    pid: u32,
    budget: &mut CaptureWorkBudget,
    open: impl FnOnce() -> io::Result<std::fs::File>,
) -> Result<(std::fs::File, String), String> {
    let table = open().map_err(|error| format!("cannot open pid {pid}'s mount table: {error}"))?;
    #[cfg(test)]
    MOUNTINFO_READS.with(|reads| reads.set(reads.get() + 1));
    let text = read_mountinfo(&table, budget).map_err(|error| {
        crate::discovery::scan::mount_table_read_reason(pid, &error.to_string())
    })?;
    Ok((table, text))
}

/// Whether the mount namespace behind an open `/proc/<pid>/mountinfo` changed
/// since the fd was opened or last polled: the kernel reports
/// `POLLPRI|POLLERR` exactly then (proc(5), `mounts_poll`). A failed poll
/// counts as a change.
pub(super) fn mount_table_changed(table: &std::fs::File) -> bool {
    let mut poll = libc::pollfd {
        fd: table.as_raw_fd(),
        events: libc::POLLPRI,
        revents: 0,
    };
    // SAFETY: one valid pollfd for an fd this function borrows, zero timeout.
    let ready = unsafe { libc::poll(&mut poll, 1, 0) };
    ready != 0 || poll.revents & (libc::POLLPRI | libc::POLLERR | libc::POLLNVAL) != 0
}

/// Reports whether this process's mount table changed after it was created,
/// so a test counting mount-table reads can tell a real change (which must be
/// read again) from a redundant read.
#[cfg(test)]
pub(crate) struct MountChangeWitness(pub(super) std::fs::File);

#[cfg(test)]
impl MountChangeWitness {
    pub(crate) fn new() -> Self {
        Self(std::fs::File::open("/proc/self/mountinfo").unwrap())
    }

    pub(crate) fn changed(&self) -> bool {
        mount_table_changed(&self.0)
    }
}

/// One retained view's mount table, read once and reused for as long as the
/// kernel reports its mount namespace unchanged (H-3). A scan used to read
/// and parse `/proc/<pid>/mountinfo` once per mapped object.
///
/// Reuse is exact, not a heuristic: the table fd stays open, and
/// `/proc/<pid>/mountinfo` reports `POLLPRI` once the namespace's mount table
/// changes after the fd was opened or last polled (proc(5); the kernel's
/// `mounts_poll`). Every use first proves "unchanged since read" with a
/// zero-timeout poll, after the object was opened, so the answer is as fresh
/// as a table read after the open — the property `open_then_mountinfo`
/// exists for. Any change, or a failed poll, reads the table again. One
/// cache serves one view: another view, or a view of another pid, reads its
/// own table.
pub(crate) struct MountTableCache {
    pub(super) table: Option<CachedMountTable>,
    pub(super) changed: fn(&std::fs::File) -> bool,
}

pub(super) struct CachedMountTable {
    pub(super) owner: (ProcessViewId, u32),
    pub(super) file: std::fs::File,
    pub(super) text: String,
}

impl Default for MountTableCache {
    fn default() -> Self {
        Self {
            table: None,
            changed: mount_table_changed,
        }
    }
}

impl MountTableCache {
    /// A cache whose change detector is `changed` instead of `poll(2)`.
    #[cfg(test)]
    pub(crate) fn with_change_detector_for_test(changed: fn(&std::fs::File) -> bool) -> Self {
        Self {
            table: None,
            changed,
        }
    }

    /// Forgets the table, so the next use reads a fresh one.
    pub(crate) fn invalidate(&mut self) {
        self.table = None;
    }

    pub(super) fn refresh(
        &mut self,
        owner: (ProcessViewId, u32),
        parked: &std::sync::Mutex<Option<ParkedMountTable>>,
        parking: Option<&SemanticResourceReserver>,
        budget: &mut CaptureWorkBudget,
        open: impl FnOnce() -> io::Result<std::fs::File>,
    ) -> Result<(), String> {
        if let Some(table) = &self.table
            && table.owner == owner
            && !(self.changed)(&table.file)
        {
            return Ok(());
        }
        self.table = None;
        let (file, text) =
            read_view_mountinfo_resumable(owner.1, parked, parking, self.changed, budget, open)?;
        self.table = Some(CachedMountTable { owner, file, text });
        Ok(())
    }

    pub(super) fn text(&self) -> &str {
        self.table.as_ref().map_or("", |table| table.text.as_str())
    }
}

pub(super) fn open_then_mountinfo_checked<T, M>(
    mut ensure_retained: impl FnMut() -> Result<(), String>,
    open: impl FnOnce() -> Result<T, String>,
    read_mountinfo: impl FnOnce() -> Result<M, String>,
) -> Result<(T, M), String> {
    ensure_retained()?;
    let opened = open()?;
    ensure_retained()?;
    let mountinfo = read_mountinfo()?;
    ensure_retained()?;
    Ok((opened, mountinfo))
}

pub(super) fn run_while_same_with<T>(
    mut still_the_same: impl FnMut() -> bool,
    action: impl FnOnce() -> T,
) -> Result<T, String> {
    if !still_the_same() {
        return Err("process generation changed before target access".into());
    }
    let result = action();
    if !still_the_same() {
        return Err("process generation changed during target access".into());
    }
    Ok(result)
}

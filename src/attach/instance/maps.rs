//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/instance.rs

use super::*;

/// Readers over the session's instance maps.
pub(crate) struct InstanceMaps<'a> {
    pub(crate) ebpf: &'a Ebpf,
}

impl InstanceMaps<'_> {
    pub(super) fn array_u64(&self, name: &str, index: u32) -> Result<u64> {
        let map: Array<&MapData, u64> =
            Array::try_from(self.ebpf.map(name).with_context(|| format!("{name} map"))?)?;
        Ok(map.get(&index, 0)?)
    }

    pub(crate) fn global(&self, file_slot: u32) -> Result<u64> {
        self.array_u64("G_EPOCH", file_slot)
    }

    pub(crate) fn fault(&self) -> Result<u64> {
        self.array_u64("INSTANCE_GEN", instance::GEN_FAULT)
    }

    pub(crate) fn sticky(&self) -> Result<u64> {
        self.array_u64("INSTANCE_GEN", instance::GEN_STICKY)
    }

    /// The live attach cell (`INSTANCE_GEN[GEN_ATTACH]`): the closure
    /// generation native stamps exec'ing records from. The absence
    /// seal reads it inside its brackets; the observer compares it to
    /// the claimed closure. UNRUN: live map access stays out of tests.
    pub(crate) fn attach_cell(&self) -> Result<u64> {
        self.array_u64("INSTANCE_GEN", instance::GEN_ATTACH)
    }

    pub(crate) fn counters(&self) -> Result<InstanceCounters> {
        let map: Array<&MapData, InstanceCounters> = Array::try_from(
            self.ebpf
                .map("INSTANCE_COUNT")
                .context("INSTANCE_COUNT map")?,
        )?;
        Ok(map.get(&0, 0)?)
    }

    /// The process record through its pidfd; `None` when it never mutated a
    /// watched file (callers refuse absence; it is not a zero admission).
    pub(crate) fn record(&self, pidfd: BorrowedFd<'_>) -> Result<Option<InstanceRecord>> {
        task_storage_lookup(self.ebpf, "PROC_EPOCH", pidfd)
    }

    /// The Detailed-only admission control row (`JOURNAL_MARKER_CTL[0]`):
    /// spent permits plus the failed latch. Userspace never writes it.
    /// Live read (UNRUN); the birth observation pulls it through the
    /// birth-row reader.
    pub(crate) fn journal_admission_control(
        &self,
    ) -> Result<p11scope_ebpf_common::JournalAdmissionControl> {
        let map: Array<&MapData, p11scope_ebpf_common::JournalAdmissionControl> = Array::try_from(
            crate::bpf_maps::instance::journal_marker::map(self.ebpf)
                .context("JOURNAL_MARKER_CTL map")?,
        )?;
        Ok(map.get(&0, 0)?)
    }

    /// The image cookie through the same pidfd (TASK_COOKIE on the leader).
    pub(crate) fn cookie(&self, pidfd: BorrowedFd<'_>) -> Result<Option<u64>> {
        task_storage_lookup(self.ebpf, "TASK_COOKIE", pidfd)
    }

    /// Raises the fault generation from userspace (hook-program misses):
    /// every later stamp carries the new value, so no call stamped before
    /// the miss can join an observation taken after it.
    pub(crate) fn raise_fault(&self) -> Result<u64> {
        self.raise_fault_won().map(|(raised, _)| raised)
    }

    /// [`Self::raise_fault`] reporting whether this raise moved the cell
    /// itself (won its compare-and-swap).
    pub(crate) fn raise_fault_won(&self) -> Result<(u64, bool)> {
        let data = match crate::bpf_maps::instance::generation::map(self.ebpf)
            .context("INSTANCE_GEN map")?
        {
            aya::maps::Map::Array(data) => data,
            other => bail!("unexpected INSTANCE_GEN variant {other:?}"),
        };
        raise_mmapped_fault(data.fd().as_fd())
    }

    /// Mints one closure generation from the mmapable attach cell: the
    /// production mint behind Session sealing (BPF stamps exec'ing
    /// records from this cell as `exec_attach_gen`). UNRUN: live map
    /// access stays out of tests; the CAS core and the mmapable
    /// wrapper are pinned over local atomics and file-backed pages.
    pub(crate) fn mint_attach_generation(&self) -> Result<u64> {
        let data = match crate::bpf_maps::instance::generation::map(self.ebpf)
            .context("INSTANCE_GEN map")?
        {
            aya::maps::Map::Array(data) => data,
            other => bail!("unexpected INSTANCE_GEN variant {other:?}"),
        };
        fetch_add_mmapped_attach(data.fd().as_fd())
    }

    /// Full cells from this object's original pidfd and watched file. The
    /// owner brackets these reads with same-domain image/health checks.
    pub(crate) fn complete_epochs(
        &self,
        pidfd: BorrowedFd<'_>,
        file: u32,
    ) -> Result<super::super::image_query::CompleteEpochs> {
        ensure!(file < instance::FILE_SLOTS, "invalid watched file slot");
        let (local, record_flags) = self.record(pidfd)?.map_or((0, 0), |record| {
            (
                record
                    .slot_plus1
                    .iter()
                    .position(|slot| *slot == u64::from(file) + 1)
                    .map_or(0, |index| record.epoch[index]),
                record.flags,
            )
        });
        Ok(super::super::image_query::CompleteEpochs {
            local,
            record_flags,
            global: self.global(file)?,
            fault: self.fault()?,
            sticky: self.sticky()?,
        })
    }
}

/// Bounded checked CAS on the mmapable fault cell, the only userspace writer
/// path that cannot lose a concurrent native compare-exchange raise.
pub(super) fn raise_mmapped_fault(fd: BorrowedFd<'_>) -> Result<(u64, bool)> {
    // SAFETY: a shared mapping of the BPF_F_MMAPABLE array's first page.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    ensure!(
        address != libc::MAP_FAILED,
        "mapping INSTANCE_GEN: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: cell 0 is an aligned u64 inside the mapped page; the kernel
    // side uses compare-exchange on the same cell.
    let cell = unsafe { &*(address as *const std::sync::atomic::AtomicU64) };
    let raised = raise_fault_cell_won(cell);
    // SAFETY: exactly the mapping created above.
    unsafe { libc::munmap(address, 4096) };
    raised
}

pub(in crate::attach) fn raise_fault_cell(cell: &std::sync::atomic::AtomicU64) -> Result<u64> {
    raise_fault_cell_won(cell).map(|(raised, _)| raised)
}

/// [`raise_fault_cell`] that also reports whether this raise won its own
/// compare-and-swap (moved the cell itself) rather than finding it already
/// moved by another raiser.
pub(in crate::attach) fn raise_fault_cell_won(
    cell: &std::sync::atomic::AtomicU64,
) -> Result<(u64, bool)> {
    use std::sync::atomic::Ordering;
    raise_fault_with_won(cell.load(Ordering::SeqCst), |seen, next| {
        cell.compare_exchange(seen, next, Ordering::SeqCst, Ordering::SeqCst)
    })
}

/// The bounded raise over one compare-and-swap seam (the real atomic cell
/// in production; a scripted swap in the contention twins).
pub(super) fn raise_fault_with(
    seen: u64,
    swap: impl FnMut(u64, u64) -> std::result::Result<u64, u64>,
) -> Result<u64> {
    raise_fault_with_won(seen, swap).map(|(raised, _)| raised)
}

pub(super) fn raise_fault_with_won(
    mut seen: u64,
    mut swap: impl FnMut(u64, u64) -> std::result::Result<u64, u64>,
) -> Result<(u64, bool)> {
    for _ in 0..8 {
        ensure!(
            seen <= u64::from(u32::MAX),
            "instance fault generation exhausted"
        );
        let next = seen + 1;
        match swap(seen, next) {
            Ok(_) => {
                ensure!(
                    next <= u64::from(u32::MAX),
                    "instance fault generation exhausted"
                );
                return Ok((next, true));
            }
            // A lost swap means another raiser (BPF or userspace) already
            // moved the cell past the value read: that is all a raise needs.
            Err(current) if current > seen => {
                ensure!(
                    current <= u64::from(u32::MAX),
                    "instance fault generation exhausted"
                );
                return Ok((current, false));
            }
            Err(current) => seen = current,
        }
    }
    bail!("instance fault generation contention")
}

/// Bounded checked fetch-add on the mmapable attach cell: production
/// closure mints from native (the cell BPF stamps into exec'ing
/// records as `exec_attach_gen`), never the interim userspace
/// counter. Returns the minted generation (1, 2, ... from zero).
pub(in crate::attach) fn mint_attach_cell(cell: &std::sync::atomic::AtomicU64) -> Result<u64> {
    use std::sync::atomic::Ordering;
    let mut seen = cell.load(Ordering::SeqCst);
    for _ in 0..8 {
        let next = seen.checked_add(1).context("attach generation exhausted")?;
        match cell.compare_exchange(seen, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Ok(next),
            Err(current) => seen = current,
        }
    }
    bail!("attach generation contention")
}

/// Mint one closure generation through the mmapable attach cell: the
/// production mint behind [`InstanceMaps::mint_attach_generation`].
/// Userspace is the cell's sole writer (native only stamps FROM it at
/// exec), so the bounded CAS cannot lose to a native writer.
pub(super) fn fetch_add_mmapped_attach(fd: BorrowedFd<'_>) -> Result<u64> {
    use p11scope_ebpf_common::instance::GEN_ATTACH;
    // SAFETY: a shared mapping of the BPF_F_MMAPABLE array's first page.
    let address = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    ensure!(
        address != libc::MAP_FAILED,
        "mapping INSTANCE_GEN: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the attach cell is an aligned u64 inside the mapped page.
    let cell = unsafe {
        &*((address as *const u8).add(usize::try_from(GEN_ATTACH).expect("attach cell index") * 8)
            as *const std::sync::atomic::AtomicU64)
    };
    let minted = mint_attach_cell(cell);
    // SAFETY: exactly the mapping created above.
    unsafe { libc::munmap(address, 4096) };
    minted
}

pub(super) fn task_storage_lookup<T: Copy + Default>(
    ebpf: &Ebpf,
    name: &str,
    pidfd: BorrowedFd<'_>,
) -> Result<Option<T>> {
    let data = match ebpf.map(name).with_context(|| format!("{name} map"))? {
        aya::maps::Map::Unsupported(data) => data,
        other => bail!("unexpected {name} map variant {other:?}"),
    };
    let key = pidfd.as_raw_fd();
    let mut value = T::default();
    let attr = BpfMapElementAttr {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
        key: (&key as *const i32) as u64,
        value: (&mut value as *mut T) as u64,
        ..BpfMapElementAttr::default()
    };
    match bpf_map_element_syscall(BPF_MAP_LOOKUP_ELEM, &attr, size_of_val(&attr)) {
        Ok(()) => Ok(Some(value)),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(error) => Err(anyhow!(error)).with_context(|| format!("looking up {name} by pidfd")),
    }
}

/// Marks this process as the observer in the epoch hooks' task storage. The
/// pidfd names the task itself, so neither a pid namespace, a reused pid nor
/// a child process can stand in for it.
pub(super) fn mark_observer(ebpf: &Ebpf) -> Result<()> {
    let data = match ebpf.map("PROC_EPOCH").context("PROC_EPOCH map")? {
        aya::maps::Map::Unsupported(data) => data,
        other => bail!("unexpected PROC_EPOCH map variant {other:?}"),
    };
    let own = crate::process::PidPin::open(std::process::id()).map_err(anyhow::Error::msg)?;
    let key = own.pidfd().map_err(anyhow::Error::msg)?.as_raw_fd();
    let value = InstanceRecord {
        flags: instance::RECORD_OBSERVER,
        ..InstanceRecord::default()
    };
    let attr = BpfMapElementAttr {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
        key: (&key as *const i32) as u64,
        value: (&value as *const InstanceRecord) as u64,
        flags: BPF_NOEXIST,
        ..BpfMapElementAttr::default()
    };
    bpf_map_element_syscall(BPF_MAP_UPDATE_ELEM, &attr, size_of_val(&attr))
        .context("marking the observer in PROC_EPOCH")
}

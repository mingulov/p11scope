//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Owned BPF ID census for privileged activation cells: snapshot the
//! maps/programs/links a session owns and pin the expected census.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt as _;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use aya::programs::ProgramError;
use aya::programs::links::FdLink;
use aya_obj::generated::{bpf_cmd, bpf_link_type};
use scopekit_elf::ElfAbi;

use super::super::{InventoryFlavor, PreparedInventory};
use super::privileged_tests::{
    Task4PerfDetail, detailed_map_data, owned_link_info_snapshot, task4_classify_perf_info,
    task4_emit_link_capability,
};
use super::{InventoryLinkIdentity, InventoryState, KernelInventoryLink};
use crate::attach::links::SingleLink;

#[derive(Default, Debug)]
pub(super) struct OwnedIds {
    pub(super) maps: BTreeSet<u32>,
    pub(super) programs: BTreeSet<u32>,
    pub(super) links: BTreeSet<u32>,
}
pub(super) fn id_exists(command: bpf_cmd, id: u32) -> Result<bool> {
    let mut attr = [id.checked_sub(1).context("nonzero owned ID")?, 0, 0];
    // GET_NEXT_ID reads the registry without acquiring any object reference.
    let result = unsafe {
        crate::attach::bpf_sys::bpf_raw(
            command as u32,
            std::ptr::addr_of_mut!(attr),
            std::mem::size_of::<[u32; 3]>(),
        )
    };
    if result == 0 {
        ensure!(attr[1] > attr[0]);
        return Ok(attr[1] == id);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOENT) {
        Ok(false)
    } else {
        Err(error.into())
    }
}
impl OwnedIds {
    pub(super) fn union(&self, other: &Self) -> Self {
        Self {
            maps: self.maps.union(&other.maps).copied().collect(),
            programs: self.programs.union(&other.programs).copied().collect(),
            links: self.links.union(&other.links).copied().collect(),
        }
    }

    pub(super) fn detailed(session: &crate::attach::Session) -> Result<Self> {
        let mut ids = Self::default();
        for (_, map) in session.ebpf.maps_for_test() {
            let id = detailed_map_data(map)?.info()?.id();
            ensure!(id_exists(bpf_cmd::BPF_MAP_GET_NEXT_ID, id)?);
            ids.maps.insert(id);
        }
        // The pause cell took its map out of the object and holds it open.
        let pause = session
            .pause_cell
            .as_ref()
            .and_then(|cell| cell.map_id())
            .context("PAUSE_PIDS map ID")?;
        ensure!(id_exists(bpf_cmd::BPF_MAP_GET_NEXT_ID, pause)?);
        ids.maps.insert(pause);
        for (_, program) in session.ebpf.programs() {
            match program.info() {
                Ok(info) => {
                    ensure!(id_exists(bpf_cmd::BPF_PROG_GET_NEXT_ID, info.id())?);
                    ids.programs.insert(info.id());
                }
                Err(ProgramError::NotLoaded) => {}
                Err(error) => return Err(error.into()),
            }
        }
        for (id, info) in owned_link_info_snapshot(&ids.programs)? {
            ensure!(id_exists(bpf_cmd::BPF_LINK_GET_NEXT_ID, id)?);
            ensure!(info.raw.id == id && ids.programs.contains(&info.raw.prog_id));
            ids.links.insert(id);
        }
        // Stage A continuity hooks are owned session links attached to the
        // session's programs, but retained in `Session.instance`, not
        // `Session.links`: the kernel enumeration finds them, so the
        // expected count includes both (0 hooks when refused).
        let expected = session.book.links().len() + session.proofs.instance().hook_link_count();
        ensure!(
            ids.links.len() == expected,
            "Detailed link IDs differ from retained links"
        );
        Ok(ids)
    }

    pub(super) fn prepared(prepared: &PreparedInventory) -> Result<Self> {
        // The caller object also carries the identity-only image baseline
        // iterator and its two maps (886ce765b): preparation checks that
        // the iterator is present but never loads it (the baseline query
        // loads it on demand), so it has no program ID here. Every other
        // program must be loaded.
        const BASELINE: &str = "p11_inventory_image_baseline";
        let callers = matches!(prepared.flavor, InventoryFlavor::Callers(_));
        let mut ids = Self::default();
        for (name, map) in prepared.ebpf.maps_for_test() {
            let id = super::super::inventory_shape(name, map)?.1.id()?;
            ensure!(id_exists(bpf_cmd::BPF_MAP_GET_NEXT_ID, id)?);
            ids.maps.insert(id);
        }
        let mut baseline_unloaded = false;
        for (name, program) in prepared.ebpf.programs() {
            if callers && name == BASELINE {
                ensure!(
                    matches!(program.info(), Err(ProgramError::NotLoaded)),
                    "caller preparation loaded the on-demand baseline iterator"
                );
                baseline_unloaded = true;
                continue;
            }
            let id = program.info()?.id();
            ensure!(id_exists(bpf_cmd::BPF_PROG_GET_NEXT_ID, id)?);
            ids.programs.insert(id);
        }
        ensure!(
            baseline_unloaded == callers,
            "caller baseline iterator presence differs from the flavor"
        );
        // Keymeta Task 7: FULL objects carry the five INFO maps (the
        // INFO_LIVE live-slot sets beside the stash, ring, kind and
        // evidence) and the three info programs beside the base
        // census; P0 keeps the pre-info shape.
        let expected_maps = if cfg!(feature = "stub-object-attributes") {
            if callers { 22 } else { 15 }
        } else if callers {
            27
        } else {
            20
        };
        let expected_programs = if cfg!(feature = "stub-object-attributes") {
            12
        } else {
            15
        };
        ensure!(
            ids.maps.len() == expected_maps && ids.programs.len() == expected_programs,
            "prepared Inventory census (maps, programs) = ({}, {}), expected ({expected_maps}, {expected_programs})",
            ids.maps.len(),
            ids.programs.len()
        );
        Ok(ids)
    }

    pub(super) fn observe_open_owned_links(&mut self) -> Result<()> {
        for (id, info) in owned_link_info_snapshot(&self.programs)? {
            ensure!(id_exists(bpf_cmd::BPF_LINK_GET_NEXT_ID, id)?);
            ensure!(info.raw.id == id && self.programs.contains(&info.raw.prog_id));
            self.links.insert(id);
        }
        Ok(())
    }

    pub(super) fn inspect_links(
        &mut self,
        state: &InventoryState,
        expected_entries: usize,
    ) -> Result<Vec<serde_json::Value>> {
        ensure!(state.links.len() == expected_entries + 2);
        // FdLink's public API exposes summary info but not its borrowed raw FD
        // or full perf metadata. Resolve all retained descriptors once while
        // this borrow keeps every real link alive; never reopen them by ID.
        let raw_infos = owned_link_info_snapshot(&self.programs)?;
        ensure!(raw_infos.len() == state.links.len());
        let mut rows = Vec::with_capacity(state.links.len());
        let mut entry_capability = None;
        for (position, link) in state.links.iter().enumerate() {
            let KernelInventoryLink::Fds(fds) = &link.handle else {
                bail!("quarantined live link");
            };
            ensure!(fds.len() == 1);
            let info = fds[0]
                .ask(|link: &SingleLink| link.as_one().map(FdLink::info))
                .flatten()
                .or_else(|| fds[0].ask(FdLink::info))
                .context("a Singles link is an Aya link")??;
            ensure!(id_exists(bpf_cmd::BPF_LINK_GET_NEXT_ID, info.id())?);
            self.links.insert(info.id());
            let observed = raw_infos
                .get(&info.id())
                .context("owned link has no retained descriptor in inspection snapshot")?;
            let raw = &observed.raw;
            ensure!(raw.id == info.id() && raw.prog_id == info.program_id());
            let kernel_common = serde_json::json!({
                "link_id":raw.id,"program_id":raw.prog_id,"type":raw.type_,
                "info_len":observed.returned_len
            });
            let (name, row) = match link.target {
                InventoryLinkIdentity::Lifecycle(name) => {
                    ensure!(raw.type_ == bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32);
                    (
                        name,
                        serde_json::json!({
                            "position":position,"role":"lifecycle","kernel_common":kernel_common,
                            "userspace_requested":{
                                "source":"retained_inventory_attach_request",
                                "program":name,"tracepoint":name
                            }
                        }),
                    )
                }
                InventoryLinkIdentity::EntryGroup(serial) => {
                    bail!("the private activation never attaches group {serial}")
                }
                InventoryLinkIdentity::Return(id) => {
                    bail!("the private activation never attaches return {id}")
                }
                InventoryLinkIdentity::ReturnGroup(serial) => {
                    bail!("the private activation never attaches return group {serial}")
                }
                InventoryLinkIdentity::Entry(id) => {
                    let entry = &state.targets.entries[id as usize];
                    ensure!(entry.id == id && position == id as usize + 2);
                    state.targets.check_pin(entry.object)?;
                    let pin = state
                        .targets
                        .pins
                        .get(&entry.object)
                        .context("missing retained Inventory target pin")?;
                    let metadata = std::fs::metadata(pin.attach_path())?;
                    let cookie = 0x5055_5347_0000_0000 | u64::from(id);
                    let detail = task4_classify_perf_info(
                        raw,
                        observed.returned_len,
                        entry.file_offset,
                        cookie,
                    )
                    .map_err(|error| {
                        // These are raw union bytes, explicitly unvalidated
                        // when a distro kernel reports an unknown ABI shape.
                        let perf = unsafe { raw.__bindgen_anon_1.perf_event };
                        let point = unsafe { perf.__bindgen_anon_1.uprobe };
                        eprintln!(
                            "TASK4_LINK_UNCLASSIFIED slot={id} info_len={} base_type={} link_id={} program_id={} raw_perf_type={} raw_offset={} raw_cookie={} validity=unvalidated error={error:#}",
                            observed.returned_len, raw.type_, raw.id, raw.prog_id,
                            perf.type_, point.offset, point.cookie
                        );
                        error
                    })?;
                    let (capability, kernel_perf_detail) = match detail {
                        Task4PerfDetail::BaseOnly515 => (
                            "base_only_5_15",
                            serde_json::json!({"capability":"base_only_5_15"}),
                        ),
                        Task4PerfDetail::Partial { type_, offset } => (
                            "partial_type_offset",
                            serde_json::json!({
                                "capability":"partial_type_offset","type":type_,"offset":offset
                            }),
                        ),
                        Task4PerfDetail::Full {
                            type_,
                            offset,
                            cookie,
                        } => (
                            "full_type_offset_cookie",
                            serde_json::json!({
                                "capability":"full_type_offset_cookie",
                                "type":type_,"offset":offset,"cookie":cookie
                            }),
                        ),
                    };
                    if let Some(prior) = entry_capability {
                        ensure!(
                            prior == capability,
                            "Inventory entry link metadata mixed capabilities"
                        );
                    } else {
                        entry_capability = Some(capability);
                    }
                    let (program, abi) = match entry.abi {
                        ElfAbi::Lp64 => ("p11_usage_entry_lp64", "Lp64"),
                        ElfAbi::Ilp32 => ("p11_usage_entry_ia32", "Ilp32"),
                    };
                    (
                        program,
                        serde_json::json!({
                            "position":position,"role":"entry","slot":id,
                            "kernel_common":kernel_common,
                            "kernel_perf_detail":kernel_perf_detail,
                            "userspace_requested":{
                                "source":"retained_inventory_attach_request",
                                "program":program,"object_id":entry.object.0,
                                "dev":metadata.dev(),"ino":metadata.ino(),
                                "offset":entry.file_offset,"cookie":cookie,"abi":abi,
                                "pin_unchanged":true
                            }
                        }),
                    )
                }
            };
            ensure!(
                state
                    .prepared
                    .ebpf
                    .program(name)
                    .context(name)?
                    .info()?
                    .id()
                    == info.program_id()
            );
            rows.push(row);
        }
        ensure!(rows.len() == expected_entries + 2);
        task4_emit_link_capability(
            expected_entries,
            entry_capability.context("Inventory entry link capability missing")?,
        )?;
        eprintln!("OWNED_IDS {self:?}");
        Ok(rows)
    }

    pub(super) fn released(&self) -> Result<()> {
        self.released_with_budget(Duration::from_secs(3))
    }

    pub(super) fn released_with_budget(&self, budget: Duration) -> Result<()> {
        let deadline = Instant::now() + budget;
        loop {
            let mut present = false;
            for (command, ids) in [
                (bpf_cmd::BPF_LINK_GET_NEXT_ID, &self.links),
                (bpf_cmd::BPF_PROG_GET_NEXT_ID, &self.programs),
                (bpf_cmd::BPF_MAP_GET_NEXT_ID, &self.maps),
            ] {
                for id in ids {
                    present |= id_exists(command, *id)?;
                }
            }
            if !present {
                eprintln!("OWNED_RELEASED {self:?}");
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "owned registry cleanup deadline: {self:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

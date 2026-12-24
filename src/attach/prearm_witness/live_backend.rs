//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/prearm_witness.rs

use super::*;
use crate::attach::bpf_sys::BPF_OBJ_GET_INFO_BY_FD;
use crate::bpf_maps::map_key;

/// Live kernel backend: real aya maps + held attach links.
/// Presence-walk deadline (§4.5, §9.3): 10 s, fails closed. An
/// engineering limit to raise when measured.
pub(crate) const WITNESS_WALK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) struct LiveBackend {
    pub(super) ebpf: crate::bpf_maps::Ebpf,
    #[allow(dead_code)]
    pub(super) links: Vec<Box<dyn std::any::Any>>,
    pub(super) last_cfg: PwCfg,
    pub(super) pidfd: Option<std::os::fd::OwnedFd>,
    #[cfg(test)]
    pub(super) last_active: u32,
    /// Last walk's `EAGAIN` resumptions and wall time (P2-7 scale cell).
    #[cfg(test)]
    pub(super) last_walk_resumptions: u64,
    #[cfg(test)]
    pub(super) last_walk_ns: u64,
}

impl LiveBackend {
    pub(crate) fn from_loaded(ebpf: crate::bpf_maps::Ebpf) -> Self {
        Self {
            ebpf,
            links: Vec::new(),
            last_cfg: PwCfg::default(),
            pidfd: None,
            #[cfg(test)]
            last_active: 0,
            #[cfg(test)]
            last_walk_resumptions: 0,
            #[cfg(test)]
            last_walk_ns: 0,
        }
    }

    /// Last walk's measurement: (`EAGAIN` resumptions, wall nanoseconds).
    #[cfg(test)]
    pub(crate) fn last_walk_measurement(&self) -> (u64, u64) {
        (self.last_walk_resumptions, self.last_walk_ns)
    }

    pub(crate) fn set_pidfd(&mut self, pidfd: Option<std::os::fd::OwnedFd>) {
        self.pidfd = pidfd;
    }

    /// Last written `active` (privileged twin check; avoids a CFG map read
    /// so the STATE/CALIB-only contract holds).
    #[cfg(test)]
    pub(crate) fn read_active(&self) -> Result<u32, String> {
        Ok(self.last_active)
    }
}

impl WitnessBackend for LiveBackend {
    type Error = String;
    fn write_cfg(&mut self, cfg: &PwCfg) -> Result<(), String> {
        use aya::maps::{Array, MapData};
        let mut map: Array<&mut MapData, PwCfg> = Array::try_from(
            self.ebpf
                .map_mut(map_key!("PW_CFG"))
                .ok_or_else(|| "missing PW_CFG map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.set(0, *cfg, 0).map_err(|e| format!("{e:?}"))?;
        self.last_cfg = *cfg;
        #[cfg(test)]
        {
            self.last_active = cfg.active;
        }
        Ok(())
    }
    fn attach(&mut self, family: DepartFamily, need_migrate: bool) -> Result<(), String> {
        let mut names = vec![PROGRAM_UNMAP, PROGRAM_TORN];
        if need_migrate {
            names.push(PROGRAM_MIGRATE);
        }
        match family {
            DepartFamily::Pair => {
                names.push(PROGRAM_DEPART_EXIT);
                names.push(PROGRAM_DEPART_EXEC);
            }
            DepartFamily::Single => names.push(PROGRAM_DEPART),
        }
        for name in names {
            if name == PROGRAM_TORN {
                let program: &mut aya::programs::FExit = self
                    .ebpf
                    .program_mut(name)
                    .ok_or_else(|| format!("missing program {name}"))?
                    .try_into()
                    .map_err(|e: aya::programs::ProgramError| format!("{e:?}"))?;
                let link = program.attach().map_err(|e| format!("{e:?}"))?;
                self.links.push(Box::new(link));
                continue;
            }
            let program: &mut aya::programs::FEntry = self
                .ebpf
                .program_mut(name)
                .ok_or_else(|| format!("missing program {name}"))?
                .try_into()
                .map_err(|e: aya::programs::ProgramError| format!("{e:?}"))?;
            let link = program.attach().map_err(|e| format!("{e:?}"))?;
            self.links.push(Box::new(link));
        }
        Ok(())
    }
    fn read_calib(&mut self, index: u32) -> Result<PwCalibSlot, String> {
        use aya::maps::{Array, MapData};
        let map: Array<&MapData, PwCalibSlot> = Array::try_from(
            self.ebpf
                .map(map_key!("PW_CALIB"))
                .ok_or_else(|| "missing PW_CALIB map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.get(&index, 0).map_err(|e| format!("{e:?}"))
    }
    fn read_self_departs(&mut self) -> Result<u64, String> {
        use aya::maps::{Array, MapData};
        let map: Array<&MapData, PwCalibSlot> = Array::try_from(
            self.ebpf
                .map(map_key!("PW_CALIB"))
                .ok_or_else(|| "missing PW_CALIB map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.get(&64, 0)
            .map(|slot| slot.hits)
            .map_err(|e| format!("{e:?}"))
    }
    fn insert_watched(&mut self, key: &PwWatchedKey, slot: u32) -> Result<(), String> {
        use aya::maps::HashMap;
        let mut map: HashMap<_, PwWatchedKey, u32> = HashMap::try_from(
            self.ebpf
                .map_mut(map_key!("PW_WATCHED"))
                .ok_or_else(|| "missing PW_WATCHED map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.insert(key, slot, 0).map_err(|e| format!("{e:?}"))
    }
}

/// `bpf_prog_info` prefix through `recursion_misses` (mirrors instance.rs).
#[repr(C)]
pub(super) struct WitnessProgInfo {
    pub(super) head: [u8; 192],
    pub(super) run_time_ns: u64,
    pub(super) run_cnt: u64,
    pub(super) recursion_misses: u64,
}

pub(super) fn witness_prog_misses(
    fd: std::os::fd::BorrowedFd<'_>,
) -> std::result::Result<u64, String> {
    use std::os::unix::io::AsRawFd as _;
    #[repr(C)]
    #[derive(Default)]
    struct Attr {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }
    let mut info = WitnessProgInfo {
        head: [0; 192],
        run_time_ns: 0,
        run_cnt: 0,
        recursion_misses: 0,
    };
    let mut attr = Attr {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of_val(&info) as u32,
        info: (&mut info as *mut WitnessProgInfo) as u64,
    };
    // SAFETY: BPF_OBJ_GET_INFO_BY_FD with a live attr and buffer.
    let rc = unsafe {
        crate::attach::bpf_sys::bpf_raw(
            BPF_OBJ_GET_INFO_BY_FD,
            &mut attr as *mut Attr,
            size_of_val(&attr),
        )
    };
    if rc == -1 {
        return Err(format!("prog info: {}", std::io::Error::last_os_error()));
    }
    if attr.info_len < 216 {
        return Err("prog info omits recursion misses".into());
    }
    Ok(info.recursion_misses)
}

impl FinalizeBackend for LiveBackend {
    type Error = String;
    fn run_walk(&mut self) -> Result<WalkOutcome, String> {
        use std::os::fd::AsFd as _;
        let prog_fd = self
            .ebpf
            .program(PROGRAM_WALK)
            .ok_or_else(|| "missing walk program".to_string())?
            .fd()
            .map_err(|e| format!("{e:?}"))?
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("{e:?}"))?;
        let link = crate::attach::identity_iter::link_create_task_vma(
            prog_fd.as_fd(),
            self.pidfd.as_ref().map(|fd| fd.as_fd()),
        )
        .map_err(|e| format!("link: {e:?}"))?;
        let iter = crate::attach::identity_iter::iter_create(link.as_fd())
            .map_err(|e| format!("iter: {e:?}"))?;
        // The walk program writes no bytes: cap 0 fails closed on any
        // output. EAGAIN resumes the same iterator (§4.5); the deadline
        // and any read error fail the walk.
        let started = crate::clock::now();
        let (result, _resumptions) = crate::attach::identity_iter::read_run_counted(
            iter.as_fd(),
            started + WITNESS_WALK_DEADLINE,
            0,
        );
        #[cfg(test)]
        {
            self.last_walk_resumptions = _resumptions;
            self.last_walk_ns = started.elapsed().as_nanos() as u64;
        }
        match result {
            Ok(_) => Ok(WalkOutcome::Done),
            Err(error) => Ok(WalkOutcome::Fatal(format!("{error:?}"))),
        }
    }
    fn read_state(&mut self) -> Result<PwState, String> {
        use aya::maps::{Array, MapData};
        let map: Array<&MapData, PwState> = Array::try_from(
            self.ebpf
                .map(map_key!("PW_STATE"))
                .ok_or_else(|| "missing PW_STATE map".to_string())?,
        )
        .map_err(|e| format!("{e:?}"))?;
        map.get(&0, 0).map_err(|e| format!("{e:?}"))
    }
    fn deactivate(&mut self) -> Result<(), String> {
        // Rewrite the cached cfg with active = 0 (no CFG map read).
        let mut cfg = self.last_cfg;
        cfg.active = 0;
        cfg.calib_tid = 0;
        self.write_cfg(&cfg).map(|_| ())
    }
    fn settle_busy(&mut self, max_flips: u32) -> Result<bool, String> {
        for _ in 0..=max_flips {
            if self.read_state()?.busy == 0 {
                return Ok(true);
            }
            crate::clock::sleep(std::time::Duration::from_millis(1));
        }
        Ok(self.read_state()?.busy == 0)
    }
    fn settle_balanced(&mut self, max_flips: u32) -> Result<bool, String> {
        Ok(settle_balance_with(
            || {
                self.read_state()
                    .ok()
                    .map(|state| (state.busy, state.pending_in, state.pending_out))
            },
            max_flips,
            || crate::clock::sleep(std::time::Duration::from_millis(1)),
        ))
    }
    fn release(&mut self) -> Result<(), String> {
        self.links.clear();
        Ok(())
    }
    fn recursion_misses(&mut self, program: &str) -> Result<u64, String> {
        use std::os::fd::AsFd as _;
        let Some(prog) = self.ebpf.program(program) else {
            return Ok(0);
        };
        let Ok(fd) = prog.fd() else {
            return Ok(0);
        };
        witness_prog_misses(fd.as_fd())
    }
}

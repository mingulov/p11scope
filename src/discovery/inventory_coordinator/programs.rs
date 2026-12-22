//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which program a process ran at the instant of a call.
//!
//! The native capture reports execs and leader exits; calls come from the
//! semantic session, another loaded object whose task tickets are never
//! comparable with these. The kernel pid and the kernel clock are common to
//! both, so the answer is a pid at an instant: the last exec of that pid
//! before the call, if no leader of that pid exited in between and every
//! earlier record has been read.

use super::*;

/// The program that made a departed process's calls: the file its exec
/// record names, and its path when exactly one is proven. Neither is
/// guessed: unknown stays unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepartedExe {
    pub dev: u64,
    pub ino: u64,
    pub path: Option<String>,
}

/// One pid's last known exec, by the kernel's own numbering.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Program {
    dev: u64,
    ino: u64,
    since_ns: u64,
    /// The leader's exit. Threads may live on, but the pid may also name
    /// another process from then on.
    until_ns: Option<u64>,
}

owned_state! {
    /// The programs of the processes the lifecycle records describe.
    #[derive(Default)]
    pub(crate) struct Programs {
        by_pid: HashMap<u32, Program>,
        /// The capture these records come from.
        domain: Option<NativeDomainId>,
        /// Every record committed before this instant has been read.
        read_through_ns: u64,
    }
}

/// As many processes as the exec records keep.
const MAX_PROGRAMS: usize = DEFAULT_MAX_EXEC_EXE_STASH;

impl Programs {
    /// Take one drained quantum, in record order.
    pub(crate) fn note_batch(&mut self, batch: &DiscoveryBatch) {
        if self.domain != Some(batch.domain) {
            *self = Self {
                domain: Some(batch.domain),
                ..Self::default()
            };
        }
        for record in &batch.records {
            let pid = (record.pid_tgid >> 32) as u32;
            let at_ns = record.hook_ts_ns;
            match record.kind {
                DISCOVERY_KIND_EXEC => self.note_exec(
                    pid,
                    Program {
                        dev: record.pointers[0],
                        ino: record.pointers[1],
                        since_ns: at_ns,
                        until_ns: None,
                    },
                ),
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
                    if let Some(program) = self.by_pid.get_mut(&pid)
                        && at_ns >= program.since_ns
                    {
                        program.until_ns.get_or_insert(at_ns);
                    }
                }
                _ => {}
            }
        }
        if batch.drained() && batch.started_ns != u64::MAX {
            self.read_through_ns = self.read_through_ns.max(batch.started_ns);
        }
    }

    fn note_exec(&mut self, pid: u32, program: Program) {
        if let Some(known) = self.by_pid.get(&pid) {
            if known.since_ns > program.since_ns {
                return;
            }
        } else if self.by_pid.len() >= MAX_PROGRAMS {
            let now_ns = program.since_ns;
            self.by_pid.retain(|_, known| {
                known
                    .until_ns
                    .is_none_or(|until| now_ns.saturating_sub(until) < EXEC_STATE_GRACE_NS)
            });
            // Still full: this pid stays unknown.
            if self.by_pid.len() >= MAX_PROGRAMS {
                return;
            }
        }
        self.by_pid.insert(pid, program);
    }

    /// Whether the pid is known to have run exec after that instant.
    pub(crate) fn exec_after(&self, pid: u32, at_ns: u64) -> bool {
        self.by_pid
            .get(&pid)
            .is_some_and(|program| program.since_ns > at_ns)
    }

    /// The exec record of the program `pid` ran at that instant. The caller
    /// answers for lost records and for comparable clocks.
    fn at(&self, pid: u32, at_ns: u64) -> Option<StashedExec> {
        let program = self.by_pid.get(&pid)?;
        let ran = program.since_ns <= at_ns
            && program.until_ns.is_none_or(|until| until > at_ns)
            && self.read_through_ns >= at_ns;
        (ran && (program.dev, program.ino) != (0, 0)).then_some(StashedExec {
            dev: program.dev,
            ino: program.ino,
            hook_ts_ns: program.since_ns,
            pid_host: pid,
            gone_since: None,
        })
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> crate::memory_counters::CounterRow {
        crate::memory_counters::counter_row(
            self.by_pid.len(),
            std::mem::size_of::<(u32, Program)>(),
            crate::memory_counters::HEAP_MAP_ENTRY,
        )
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The program that made a call at `at_ns`, or `None` when that is not
    /// proven. The path is best effort: a file two paths name keeps only
    /// its identity, and past `deadline` no file is probed.
    pub(super) fn program_at(
        &mut self,
        pid: u32,
        at_ns: u64,
        deadline: Instant,
    ) -> Option<DepartedExe> {
        let domain = self.programs.domain?;
        if self.exec_evidence_lost(domain) || !self.leader_exit.clocks_comparable() {
            return None;
        }
        let exec = self.programs.at(pid, at_ns)?;
        let path = (Instant::now() < deadline)
            .then(|| {
                let (learned, all_learned) = Self::scan_exe_candidates_cached(
                    &self.adapter,
                    &mut HashMap::new(),
                    |exe| exe.ino == exec.ino && Instant::now() < deadline,
                    crate::discovery::unbound_exe::real_maps_identity,
                );
                self.resolve_unbound_exe(exec, &learned, &all_learned)
            })
            .filter(|exe| exe.identity_candidates.len() == 1)
            .and_then(|exe| exe.path);
        Some(DepartedExe {
            dev: exec.dev,
            ino: exec.ino,
            path,
        })
    }
}

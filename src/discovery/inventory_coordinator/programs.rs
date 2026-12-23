//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which program a process ran at the instant of a call.
//!
//! The native capture reports execs and leader exits; calls come from the
//! semantic session, another loaded object whose task tickets are never
//! comparable with these. The kernel pid and the kernel clock are common to
//! both, so the answer is a pid at an instant: the last exec of that pid
//! before the call, if no leader of that pid exited in between and every
//! earlier record has been read. A later exec does not change that answer.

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

/// One exec of a pid, by the kernel's own numbering.
#[derive(Debug, Clone, Copy)]
struct Program {
    dev: u64,
    ino: u64,
    since_ns: u64,
    /// The leader's exit. Threads may live on, but the pid may also name
    /// another process from then on.
    until_ns: Option<u64>,
}

/// A pid's last exec and the one before it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PidPrograms {
    last: Program,
    before: Option<Program>,
    /// The latest exec of this pid that is no longer kept.
    forgotten_ns: u64,
}

impl PidPrograms {
    fn take(&mut self, program: Program) {
        let older = if program.since_ns >= self.last.since_ns {
            std::mem::replace(&mut self.last, program)
        } else {
            program
        };
        let dropped = match self.before {
            Some(before) if before.since_ns > older.since_ns => older,
            before => {
                self.before = Some(older);
                let Some(before) = before else { return };
                before
            }
        };
        self.forgotten_ns = self.forgotten_ns.max(dropped.since_ns);
    }

    fn execs(&self) -> impl Iterator<Item = &Program> {
        std::iter::once(&self.last).chain(&self.before)
    }
}

owned_state! {
    /// The programs of the processes the lifecycle records describe.
    #[derive(Default)]
    pub(crate) struct Programs {
        by_pid: HashMap<u32, PidPrograms>,
        /// The capture these records come from.
        domain: Option<NativeDomainId>,
        /// When the pass that revalidated the callers older than each
        /// capture's exec records had read them all.
        revalidated_ns: HashMap<NativeDomainId, u64>,
        /// The latest exec of any pid that is not kept at all.
        forgotten_ns: u64,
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
                revalidated_ns: std::mem::take(&mut self.revalidated_ns),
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
                    if let Some(known) = self.by_pid.get_mut(&pid)
                        && at_ns >= known.last.since_ns
                    {
                        known.last.until_ns.get_or_insert(at_ns);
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
        let at_ns = program.since_ns;
        if let Some(known) = self.by_pid.get_mut(&pid) {
            known.take(program);
            return;
        }
        if self.by_pid.len() >= MAX_PROGRAMS {
            let forgotten_ns = &mut self.forgotten_ns;
            self.by_pid.retain(|_, known| {
                let kept = known
                    .last
                    .until_ns
                    .is_none_or(|until| at_ns.saturating_sub(until) < EXEC_STATE_GRACE_NS);
                if !kept {
                    *forgotten_ns = (*forgotten_ns).max(known.last.since_ns);
                }
                kept
            });
            // Still full: this pid stays unknown.
            if self.by_pid.len() >= MAX_PROGRAMS {
                self.forgotten_ns = self.forgotten_ns.max(at_ns);
                return;
            }
        }
        self.by_pid.insert(
            pid,
            PidPrograms {
                last: program,
                before: None,
                forgotten_ns: 0,
            },
        );
    }

    /// The revalidation of `domain` is complete.
    pub(super) fn note_revalidated(&mut self, domain: NativeDomainId, at_ns: Option<u64>) {
        if let Some(at_ns) = at_ns {
            self.revalidated_ns.entry(domain).or_insert(at_ns);
        }
    }

    /// Whether the pid is known to have run exec after that instant.
    pub(crate) fn exec_after(&self, pid: u32, at_ns: u64) -> bool {
        self.by_pid
            .get(&pid)
            .is_some_and(|known| known.last.since_ns > at_ns)
    }

    /// Whether the records hold no exec of the pid after `from_ns` and up to
    /// `to_ns`. The caller answers for the start of the records, for lost
    /// ones and for comparable clocks.
    fn no_exec_between(&self, pid: u32, from_ns: u64, to_ns: u64) -> bool {
        self.forgotten_ns <= from_ns
            && self.read_through_ns >= to_ns
            && self.by_pid.get(&pid).is_none_or(|known| {
                known.forgotten_ns <= from_ns
                    && known
                        .execs()
                        .all(|exec| exec.since_ns <= from_ns || exec.since_ns > to_ns)
            })
    }

    /// Whether the pid ran exec after `from_ns` and up to `to_ns`, and `None`
    /// while the records are not read through that instant. The caller answers
    /// for the start of the records, for lost ones and for comparable clocks.
    pub(super) fn exec_between(&self, pid: u32, from_ns: u64, to_ns: u64) -> Option<bool> {
        (self.read_through_ns >= to_ns).then(|| !self.no_exec_between(pid, from_ns, to_ns))
    }

    /// The exec record of the program `pid` ran at that instant. The caller
    /// answers for lost records and for comparable clocks.
    fn at(&self, pid: u32, at_ns: u64) -> Option<StashedExec> {
        let program = self
            .by_pid
            .get(&pid)?
            .execs()
            .find(|program| program.since_ns <= at_ns)?;
        let ran =
            program.until_ns.is_none_or(|until| until > at_ns) && self.read_through_ns >= at_ns;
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
            std::mem::size_of::<(u32, PidPrograms)>(),
            crate::memory_counters::HEAP_MAP_ENTRY,
        )
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The caller that made a call at `at_ns` and then ran another program:
    /// it was admitted before the call, its pin held until the exec that
    /// ended it, and no exec lies between the start of its scan and both the
    /// call and the last read of its image. A caller older than the exec
    /// records counts when the binder's revalidation found it unchanged.
    /// `None` when any of this is not proven.
    pub(super) fn caller_before_exec(&self, pid: u32, at_ns: u64) -> Option<CallerId> {
        let domain = self.programs.domain?;
        if self.exec_evidence_lost(domain) || !self.leader_exit.clocks_comparable() {
            return None;
        }
        self.adapter
            .records()
            .filter(|record| {
                record.pid == pid
                    && record.lifecycle == CallerLifecycle::ExecRetired
                    && record.admitted_ns != 0
                    && record.admitted_ns <= at_ns
            })
            .max_by_key(|record| record.admitted_ns)
            .filter(|record| {
                let from_ns = record.first_seen_ns;
                let last_read = if self.binder.execs_covered_since(domain, from_ns) {
                    self.adapter.rechecked_ns(record.id)
                } else if self.binder.revalidated(domain, record.id) {
                    self.programs.revalidated_ns.get(&domain).copied()
                } else {
                    None
                };
                last_read.is_some_and(|read_ns| {
                    self.programs
                        .no_exec_between(pid, from_ns, at_ns.max(read_ns))
                })
            })
            .map(|record| record.id)
    }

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

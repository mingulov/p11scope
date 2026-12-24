//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/pid_continuity.rs

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecClass {
    Unknown,
    SameTaskCandidate,
    TaskReplaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecObservation {
    pub(crate) pid: u32,
    pub(crate) class: ExecClass,
    pub(crate) hook_ts_ns: u64,
    pub(crate) observation_serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EmptyRead {
    pub(crate) read_started_ns: u64,
    pub(crate) producer_position: usize,
    pub(crate) observation_serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct LifecycleFacts {
    pub(crate) latest_exec: Option<ExecObservation>,
    /// The last exec record. Unlike `latest_exec` it stays after an exit or a
    /// fault: neither puts another program into the process.
    pub(crate) last_exec: Option<ExecObservation>,
    pub(crate) greatest_break_ns: Option<u64>,
    pub(crate) observation_serial: u64,
    pub(crate) fault_serial: u64,
    pub(crate) empty: Option<EmptyRead>,
}

impl LifecycleFacts {
    /// Whether the process ran another program after `before` was taken. An
    /// exec stamped strictly before `since` is outside; one without a time
    /// stamp never is. An exit is not another program. A fault may hide an
    /// exec: the caller compares `fault_serial` too.
    pub(crate) fn exec_since(&self, before: &Self, since: Option<u64>) -> bool {
        self.last_exec != before.last_exec
            && !matches!(
                (self.last_exec, since),
                (Some(exec), Some(since)) if exec.hook_ts_ns != 0 && exec.hook_ts_ns < since
            )
    }

    /// Whether an exec was recorded. An exit takes the latest exec away but
    /// comes after it. `None`: a fault may have hidden it.
    pub(crate) fn exec_recorded(&self) -> Option<bool> {
        if self.latest_exec.is_some() || self.greatest_break_ns.is_some() {
            Some(true)
        } else {
            (self.fault_serial == 0).then_some(false)
        }
    }
}

#[derive(Default)]
pub(super) struct LifecycleState {
    pub(super) facts: LifecycleFacts,
    pub(super) last_lifecycle_ns: Option<u64>,
    pub(super) last_read_ns: Option<u64>,
    pub(super) read_valid: bool,
    pub(super) exhausted: bool,
    pub(super) terminal: bool,
}

impl LifecycleState {
    pub(super) fn fault(&mut self) {
        self.facts.empty = None;
        self.facts.latest_exec = None;
        match self
            .facts
            .fault_serial
            .checked_add(1)
            .filter(|serial| *serial != u64::MAX)
        {
            Some(serial) => self.facts.fault_serial = serial,
            None => self.exhausted = true,
        }
    }

    pub(super) fn next_observation(&mut self) -> Option<u64> {
        let serial = self
            .facts
            .observation_serial
            .checked_add(1)
            .filter(|serial| *serial != u64::MAX);
        if let Some(serial) = serial {
            self.facts.observation_serial = serial;
        } else {
            self.exhausted = true;
            self.fault();
        }
        serial
    }
}

pub(super) struct LifecycleObserver {
    pub(super) pid: NonZeroU32,
    pub(super) domain: DiscoveryDomain,
    pub(super) state: Mutex<LifecycleState>,
    pub(super) resample_read_clock: bool,
    #[cfg(test)]
    pub(super) read_clocks: Mutex<std::collections::VecDeque<Option<u64>>>,
}

/// A clone observes the Session's existing raw cursor; it owns no consumer.
#[derive(Clone)]
pub(crate) struct PidLifecycleTap(pub(super) Arc<LifecycleObserver>);

impl PidLifecycleTap {
    pub(in crate::attach) fn new(pid: NonZeroU32, domain: DiscoveryDomain) -> Self {
        Self(Arc::new(LifecycleObserver {
            pid,
            domain,
            state: Mutex::new(LifecycleState::default()),
            resample_read_clock: true,
            #[cfg(test)]
            read_clocks: Mutex::new(std::collections::VecDeque::new()),
        }))
    }

    pub(crate) fn matches_domain(&self, domain: &DiscoveryDomain) -> bool {
        self.0.domain.same_allocation(domain)
    }

    pub(crate) fn same_observer(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(in crate::attach) fn facts(&self) -> Result<LifecycleFacts, PidContinuityRefusal> {
        let state = self
            .0
            .state
            .lock()
            .map_err(|_| PidContinuityRefusal::Unavailable)?;
        if state.terminal {
            return Err(PidContinuityRefusal::Terminal);
        }
        if state.exhausted {
            return Err(PidContinuityRefusal::Serial);
        }
        Ok(state.facts)
    }

    /// Clear the prior frontier even when the next result is BUSY or malformed.
    pub(crate) fn begin_read(&self, started_ns: Option<u64>) -> Option<u64> {
        // The raw cursor's generic clock is not an origin proof. Production
        // samples again only AFTER origin validation, immediately before read.
        #[cfg(test)]
        let started_ns = self
            .0
            .read_clocks
            .lock()
            .ok()
            .and_then(|mut clocks| clocks.pop_front())
            .unwrap_or(started_ns);
        let started_ns = if self.0.resample_read_clock {
            started_ns.and_then(|_| comparable_monotonic_ns())
        } else {
            started_ns.filter(|_| clock_origins_comparable())
        };
        let mut state = self.0.state.lock().ok()?;
        state.facts.empty = None;
        state.read_valid = false;
        if state.terminal || state.exhausted {
            return None;
        }
        let Some(started) = started_ns.filter(|time| {
            *time != 0 && state.last_read_ns.is_none_or(|previous| *time >= previous)
        }) else {
            state.fault();
            return None;
        };
        state.last_read_ns = Some(started);
        state.read_valid = true;
        Some(started)
    }

    pub(crate) fn observe_record(&self, record: &DiscoveryRecord) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        state.facts.empty = None;
        if state.terminal || state.exhausted {
            return;
        }
        let Some(serial) = state.next_observation() else {
            return;
        };
        if (record.pid_tgid >> 32) as u32 != self.0.pid.get()
            || !matches!(
                record.kind,
                DISCOVERY_KIND_EXEC
                    | DISCOVERY_KIND_LEADER_EXIT
                    | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            )
        {
            return;
        }
        let class = if record.kind == DISCOVERY_KIND_EXEC {
            match record.case_id {
                DISCOVERY_EXEC_UNKNOWN => Some(ExecClass::Unknown),
                DISCOVERY_EXEC_SAME_TASK_CANDIDATE => Some(ExecClass::SameTaskCandidate),
                DISCOVERY_EXEC_TASK_REPLACED => Some(ExecClass::TaskReplaced),
                _ => {
                    state.fault();
                    return;
                }
            }
        } else {
            None
        };
        let timestamp = record.hook_ts_ns;
        let exec = class.map(|class| ExecObservation {
            pid: self.0.pid.get(),
            class,
            hook_ts_ns: timestamp,
            observation_serial: serial,
        });
        state.facts.last_exec = exec.or(state.facts.last_exec);
        // Even an out-of-order breaking record cannot be hidden by a later EXEC.
        if class != Some(ExecClass::SameTaskCandidate) && timestamp != 0 {
            state.facts.greatest_break_ns = Some(
                state
                    .facts
                    .greatest_break_ns
                    .map_or(timestamp, |previous| previous.max(timestamp)),
            );
        }
        if timestamp == 0
            || state
                .last_lifecycle_ns
                .is_some_and(|previous| timestamp <= previous)
        {
            state.fault();
            return;
        }
        state.last_lifecycle_ns = Some(timestamp);
        if !state.read_valid {
            return;
        }
        state.facts.latest_exec = exec;
    }

    pub(crate) fn observe_malformed(&self) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        if state.terminal || state.exhausted {
            return;
        }
        if state.next_observation().is_some() {
            state.fault();
        }
    }

    /// Construction, wiring and direct map-health failures have no raw record.
    pub(crate) fn observe_failure(&self) {
        if let Ok(mut state) = self.0.state.lock()
            && !state.terminal
            && !state.exhausted
        {
            state.fault();
        }
    }

    pub(crate) fn observe_empty(&self, started_ns: Option<u64>, producer: usize, consumer: usize) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        state.facts.empty = None;
        if state.terminal || state.exhausted || !state.read_valid || producer != consumer {
            return;
        }
        if let Some(read_started_ns) = started_ns.filter(|time| Some(*time) == state.last_read_ns) {
            state.facts.empty = Some(EmptyRead {
                read_started_ns,
                producer_position: producer,
                observation_serial: state.facts.observation_serial,
            });
        }
    }

    pub(crate) fn invalidate_terminal(&self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.terminal = true;
            state.facts.empty = None;
            state.facts.latest_exec = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn test_for(pid: u32, domain: DiscoveryDomain) -> Self {
        Self(Arc::new(LifecycleObserver {
            pid: NonZeroU32::new(pid).unwrap(),
            domain,
            state: Mutex::new(LifecycleState::default()),
            resample_read_clock: false,
            read_clocks: Mutex::new(std::collections::VecDeque::new()),
        }))
    }

    #[cfg(test)]
    pub(crate) fn test_pid(&self) -> u32 {
        self.0.pid.get()
    }

    #[cfg(test)]
    pub(crate) fn test_facts(&self) -> Result<LifecycleFacts, PidContinuityRefusal> {
        self.facts()
    }
}

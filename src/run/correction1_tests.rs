//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;
use crate::events::{EventDrain, ScriptedRecords};
use crate::history::{Membership, TaskMembership};
use p11scope_ebpf_common::{Event, ImageIdentity, capture, event_type};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    os::fd::{AsRawFd, OwnedFd, RawFd},
    rc::Rc,
};

#[derive(Default)]
struct MembershipScript {
    candidates: BTreeMap<u32, Arc<OwnedFd>>,
    samples: BTreeMap<RawFd, Membership>,
    queries: usize,
}
#[derive(Clone, Default)]
struct Adapter(Rc<RefCell<MembershipScript>>);
impl TaskMembership for Adapter {
    fn candidate(&mut self, pid: u32) -> Option<Arc<OwnedFd>> {
        self.0.borrow_mut().queries += 1;
        self.0.borrow().candidates.get(&pid).cloned()
    }
    fn sample(&mut self, original: &OwnedFd) -> Membership {
        self.0.borrow_mut().queries += 1;
        self.0
            .borrow()
            .samples
            .get(&original.as_raw_fd())
            .copied()
            .unwrap_or(Membership::Unavailable)
    }
}
impl Adapter {
    fn bind(&self, pid: u32, cookie: u64) -> Arc<OwnedFd> {
        let fd: OwnedFd = File::open("/dev/null").unwrap().into();
        let fd = Arc::new(fd);
        self.0.borrow_mut().candidates.insert(pid, fd.clone());
        self.set(&fd, Membership::Live { domain: 1, cookie });
        fd
    }
    fn set(&self, fd: &OwnedFd, sample: Membership) {
        self.0.borrow_mut().samples.insert(fd.as_raw_fd(), sample);
    }
}
fn plan(authorized: bool) -> crate::plan::AttachPlan {
    crate::plan::AttachPlan::from_slots(
        ["C_OpenSession", "C_Sign", "C_GetInfo"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| crate::plan::Slot {
                index: index as u32,
                descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
                object: crate::plan::TEST_PINNED_OBJECT,
                object_path: "/opt/p11.so".into(),
                file_offset: index as u64 * 16,
                names: vec![name.into()],
                aliased: false,
                semantics: if authorized {
                    crate::kinds::descriptor(name).unwrap()
                } else {
                    p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                },
                semantic_authorized: authorized,
                semantic_ambiguous: false,
                fork_safe: true,
                module_ids: vec![crate::plan::ModuleId(0)],
            })
            .collect(),
    )
}
fn event(pid: u32, cookie: u64, slot: u32) -> Event {
    Event {
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 0,
        },
        event_type: event_type::CALL,
        pid_tgid: u64::from(pid) << 32,
        session: 7,
        slot_id: 3,
        slot,
        capture: capture::OUTPUT_NON_NULL,
        ..Event::default()
    }
}
struct Consumer {
    state: semantics::State,
    tracker: process::Tracker,
    tracer: trace::Tracer,
    adapter: Adapter,
    trace: bool,
    output: Vec<u8>,
}
impl Consumer {
    fn new(trace: bool, authorized: bool) -> Self {
        let adapter = Adapter::default();
        let plan = plan(authorized);
        Self {
            state: semantics::State::new(&plan),
            tracker: process::Tracker::with_membership(1, 16, 16, Box::new(adapter.clone())),
            tracer: trace::Tracer::new(&plan),
            adapter,
            trace,
            output: Vec::new(),
        }
    }
    fn feed(&mut self, records: impl IntoIterator<Item = Event>) {
        self.feed_domain(self.tracker.producer_domain(), records);
    }
    fn feed_domain(&mut self, domain: u64, records: impl IntoIterator<Item = Event>) {
        let mut drain =
            EventDrain::over_test_domain(ScriptedRecords::events(records, usize::MAX), domain);
        let scope = Scope::Cgroup {
            id: 0,
            path: "/".into(),
            dir: Arc::new(File::open("/").unwrap()),
        };
        if self.trace {
            drain_trace_events_from_with_identities(
                &mut drain,
                (
                    &mut None,
                    &mut self.state,
                    &mut self.tracker,
                    &scope,
                    &mut self.tracer,
                ),
                None,
                #[cfg(feature = "h6-reexec-diagnostic")]
                None,
                (&mut self.output, &mut true, &mut None::<Vec<u8>>),
                Some(crate::events::LIVE_POLL_QUANTUM),
            )
            .unwrap();
        } else {
            drain_profile_events(
                &mut drain,
                &mut self.state,
                &mut self.tracker,
                &scope,
                Some(crate::events::LIVE_POLL_QUANTUM),
            )
            .unwrap();
        }
        assert_eq!(drain.source().remaining(), 0);
    }
    fn vector(&self) -> (u64, u64, u64, u64, u64, u64) {
        let s = self.state.sessions();
        (
            s.opened,
            s.inherited,
            s.closed,
            s.opened
                .saturating_add(s.inherited)
                .saturating_sub(s.closed),
            s.peak_concurrent,
            self.state.pending_at_end(),
        )
    }
}

#[test]
fn replacement_first_open_retains_unfenced_predecessor_in_both_drains() {
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        let old = c.adapter.bind(100, 90);
        let mut pending = event(100, 90, 1);
        pending.rv = pkcs11_types::CkRv::PENDING.0;
        c.feed([event(100, 90, 0), pending]);
        assert_eq!(c.vector(), (1, 0, 0, 1, 1, 1));
        let replacement = c.adapter.bind(100, 4);
        c.adapter.set(&old, Membership::Exited);
        // Actual capture drains before polling exits. No preceding poll here.
        c.feed([event(100, 4, 0)]);
        assert_eq!(c.vector(), (2, 0, 0, 2, 2, 1));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
        assert!(c.tracker.poll_exited().is_empty());
        assert!(c.tracker.poll_exited().is_empty());
        assert_eq!(c.vector(), (2, 0, 0, 2, 2, 1));
        apply_confirmed_retirement(
            &mut c.tracker,
            &mut c.state,
            semantics::ProcessKey::history(1, 90, 0, 100),
        );
        c.feed([event(100, 90, 0)]);
        assert_eq!(c.vector(), (2, 0, 1, 1, 2, 0));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 1);
        c.adapter.set(&replacement, Membership::Exited);
        assert!(c.tracker.poll_exited().is_empty());
        assert!(c.tracker.poll_exited().is_empty());
        assert_eq!(c.vector(), (2, 0, 1, 1, 2, 0));
        apply_confirmed_retirement(
            &mut c.tracker,
            &mut c.state,
            semantics::ProcessKey::history(1, 4, 0, 100),
        );
        apply_confirmed_retirement(
            &mut c.tracker,
            &mut c.state,
            semantics::ProcessKey::history(1, 4, 0, 100),
        );
        assert_eq!(c.vector(), (2, 0, 2, 0, 2, 0));
        if trace {
            assert_eq!(c.tracer.raw_calls(), 4);
        }
    }
}

#[test]
fn producer_admission_ignores_optional_control_samples_without_retiring() {
    for trace in [false, true] {
        for old_sample in [
            Membership::Live {
                domain: 1,
                cookie: 90,
            },
            Membership::Unavailable,
            Membership::Live {
                domain: 2,
                cookie: 90,
            },
        ] {
            let mut c = Consumer::new(trace, true);
            let old = c.adapter.bind(100, 90);
            c.adapter.bind(200, 20);
            c.feed([event(100, 90, 0), event(200, 20, 0)]);
            c.adapter.bind(100, 4);
            c.adapter.set(&old, old_sample);
            c.feed([event(100, 4, 0), event(100, 4, 2)]);
            assert!(c.tracker.poll_exited().is_empty());
            assert_eq!(c.vector(), (3, 0, 0, 3, 3, 0));
            assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
            // Exit alone changes no semantic eligibility; all histories survive.
            c.adapter.set(&old, Membership::Exited);
            c.feed([event(100, 4, 2)]);
            assert_eq!(c.vector(), (3, 0, 0, 3, 3, 0));
        }
    }
}

#[test]
fn replacement_first_birth_fork_keeps_independent_unfenced_old_child() {
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        c.adapter.bind(100, 90);
        let old_child = c.adapter.bind(200, 80);
        c.feed([event(100, 90, 0), event(200, 80, 0)]);
        c.adapter.bind(200, 4);
        c.adapter.set(&old_child, Membership::Exited);
        let mut birth = event(100, 90, 0);
        birth.event_type = event_type::FORK;
        birth.session = 200;
        birth.child_image = ImageIdentity {
            task_cookie: 4,
            exec_id: 0,
        };
        c.feed([birth]);
        assert_eq!(c.vector(), (2, 1, 0, 3, 3, 0));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
        let key = semantics::ProcessKey::history(1, 4, 0, 200);
        assert!(c.state.session_pseudonym_process(key, 0, 7).is_some());
        c.feed([event(200, 4, 2), birth]);
        assert_eq!(c.vector(), (2, 1, 0, 3, 3, 0));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 1);
    }
}

#[test]
fn authentic_unbound_and_closed_trace_withholds_unverified_provider_semantics() {
    for closed in [false, true] {
        let mut c = Consumer::new(true, false);
        if closed {
            let fd = c.adapter.bind(100, 90);
            c.feed([event(100, 90, 2)]);
            c.adapter.set(&fd, Membership::Exited);
            assert!(c.tracker.poll_exited().is_empty());
            apply_confirmed_retirement(
                &mut c.tracker,
                &mut c.state,
                semantics::ProcessKey::history(1, 90, 0, 100),
            );
            c.output.clear();
        }
        let before = c.tracer.raw_calls();
        let mut ev = event(100, 90, 0);
        ev.capture |= capture::MECHANISM_VALUE;
        ev.mechanism = 1;
        c.feed([ev]);
        let line = String::from_utf8(c.output).unwrap();
        assert!(line.contains("C_OpenSession"), "{line}");
        assert!(!line.contains("[semantics unverified]"), "{line}");
        assert!(!line.contains("sess#"));
        assert!(!line.contains("CKM_"));
        assert_eq!(c.tracer.raw_calls(), before + 1);
        assert_eq!(
            c.state.semantic_evidence().semantic_history_drops,
            u64::from(closed)
        );
        assert_eq!(c.state.sessions().opened, 0);
        assert!(c.state.mechanisms().is_empty());
    }
}

#[test]
fn correction2_unseeded_first_call_after_reap_or_unavailable_is_admitted() {
    for trace in [false, true] {
        for outcome in [Membership::Exited, Membership::Unavailable] {
            let mut c = Consumer::new(trace, true);
            let fd = c.adapter.bind(100, 90);
            c.adapter.set(&fd, outcome);
            c.feed([event(100, 90, 0)]);
            assert_eq!(c.vector(), (1, 0, 0, 1, 1, 0));
            assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
            assert_eq!(
                c.adapter.0.borrow().queries,
                0,
                "events grant no live/control binding"
            );
            if trace {
                assert_eq!(c.tracer.raw_calls(), 1);
            }
        }
    }
}

#[test]
fn correction2_first_fork_after_both_reaped_preserves_inheritance_once() {
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        let parent = c.adapter.bind(100, 90);
        let child = c.adapter.bind(200, 4);
        c.adapter.set(&parent, Membership::Exited);
        c.adapter.set(&child, Membership::Exited);
        c.feed([event(100, 90, 0)]);
        let mut birth = event(100, 90, 0);
        birth.event_type = event_type::FORK;
        birth.session = 200;
        birth.child_image = ImageIdentity {
            task_cookie: 4,
            exec_id: 0,
        };
        c.feed([birth]);
        assert_eq!(c.vector(), (1, 1, 0, 2, 2, 0));
        c.feed([event(200, 4, 2), birth]);
        assert_eq!(c.vector(), (1, 1, 0, 2, 2, 0));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 1);
        assert_eq!(c.adapter.0.borrow().queries, 0);
    }
}

#[test]
fn correction2_first_fork_establishes_empty_parent_without_inventing_sessions() {
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        let mut birth = event(100, 90, 0);
        birth.event_type = event_type::FORK;
        birth.session = 200;
        birth.child_image = ImageIdentity {
            task_cookie: 4,
            exec_id: 0,
        };
        c.feed([birth]);
        assert_eq!(c.vector(), (0, 0, 0, 0, 0, 0));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
        c.feed([event(200, 4, 0), birth]);
        assert_eq!(c.vector(), (1, 0, 0, 1, 1, 0));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 1);
    }
}

#[test]
fn correction2_same_pid_live_original_does_not_activate_or_close_other_cookie() {
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        let original = c.adapter.bind(100, 90);
        c.feed([event(100, 90, 0)]);
        c.adapter.bind(100, 4);
        c.feed([event(100, 4, 0)]);
        assert_eq!(c.vector(), (2, 0, 0, 2, 2, 0));
        c.adapter.set(&original, Membership::Exited);
        assert!(c.tracker.poll_exited().is_empty());
        c.feed([event(100, 90, 2)]);
        assert_eq!(c.vector(), (2, 0, 0, 2, 2, 0));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
        assert_eq!(c.adapter.0.borrow().queries, 0);
    }
}

#[test]
fn correction2_invalid_closed_lower_exec_foreign_and_capacity_are_counted_once() {
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        c.tracker = process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 1);
        c.feed([event(100, 90, 0)]);
        let mut successor = event(100, 90, 0);
        successor.image.exec_id = 1;
        c.feed([successor]);
        assert_eq!(c.vector(), (2, 0, 1, 1, 1, 0));
        // Foreign or old exact retirement cannot retire the retained successor.
        for key in [
            semantics::ProcessKey::history(2, 90, 1, 100),
            semantics::ProcessKey::history(1, 90, 0, 100),
        ] {
            apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        }
        assert_eq!(c.vector(), (2, 0, 1, 1, 1, 0));
        for (index, (domain, ev)) in [
            (1, event(100, 90, 0)), // lower exec
            (1, event(100, 0, 0)),  // invalid zero cookie
            (2, successor),         // foreign source domain
            (1, event(100, 4, 0)),  // finite cookie budget exhausted
            (1, event(0, 90, 0)),   // malformed producer PID
        ]
        .into_iter()
        .enumerate()
        {
            c.feed_domain(domain, [ev]);
            assert_eq!(
                c.state.semantic_evidence().semantic_history_drops,
                index as u64 + 1
            );
            assert_eq!(c.vector(), (2, 0, 1, 1, 1, 0));
        }
        let key = semantics::ProcessKey::history(1, 90, 1, 100);
        apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        assert_eq!(c.vector(), (2, 0, 2, 0, 1, 0));
        c.feed([successor]); // Explicitly Closed is permanent.
        c.feed_domain(0, [successor]);
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 7);
        assert_eq!(c.vector(), (2, 0, 2, 0, 1, 0));
        if trace {
            assert_eq!(c.tracer.raw_calls(), 9);
        }
    }
}

#[test]
fn correction2_production_admission_split_marks_unadmitted_per_cgroup() {
    // The production `identify_tracked` arm routes every admission
    // miss to `reject_unadmitted` (per-row mark) while foreign-domain
    // and non-CALL rejections keep `reject_history` (no mark).
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        c.state = semantics::State::for_capture(
            &plan(true),
            CapturePolicy::Allowlisted,
            crate::events::EventsDomain::test_standin(1),
        );
        c.tracker = process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 1);
        let mut admitted = event(100, 90, 0);
        admitted.cgroup_id = 1001;
        c.feed([admitted]);
        let mut successor = admitted;
        successor.image.exec_id = 1;
        successor.cgroup_id = 1002;
        c.feed([successor]);
        // Five admission misses, each on its own cgroup row.
        let mut stale = admitted;
        stale.cgroup_id = 1011; // lower exec than the recorded successor
        let mut zero_cookie = event(100, 0, 0);
        zero_cookie.cgroup_id = 1012;
        let mut zero_pid = event(0, 90, 0);
        zero_pid.cgroup_id = 1013;
        let mut full = event(100, 4, 0);
        full.cgroup_id = 1014; // registry holds one generation at limit 1
        c.feed([stale, zero_cookie, zero_pid, full]);
        let key = semantics::ProcessKey::history(1, 90, 1, 100);
        apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        let mut closed = successor;
        closed.cgroup_id = 1015;
        c.feed([closed]);
        // Controls: a foreign domain counts without the mark; a
        // non-CALL kind counts no row at all.
        let mut foreign = successor;
        foreign.cgroup_id = 1021;
        c.feed_domain(2, [foreign]);
        let mut non_call = successor;
        non_call.event_type = 99; // unknown non-CALL kind
        non_call.cgroup_id = 1022;
        c.feed([non_call]);

        let rows = c.state.cgroups();
        for id in [1001, 1002] {
            assert_eq!(rows[&id].calls, 1, "trace={trace} row={id}");
            assert_eq!(rows[&id].unadmitted, 0, "trace={trace} row={id}");
        }
        for id in [1011, 1012, 1013, 1014, 1015] {
            assert_eq!(rows[&id].calls, 1, "trace={trace} row={id}");
            assert_eq!(rows[&id].unadmitted, 1, "trace={trace} row={id}");
        }
        assert_eq!(rows[&1021].calls, 1, "trace={trace}");
        assert_eq!(rows[&1021].unadmitted, 0, "trace={trace}");
        assert!(!rows.contains_key(&1022), "trace={trace}");
        // The older history/drop accounting is unchanged: five misses
        // plus the foreign and non-CALL rejections.
        assert_eq!(
            c.state.semantic_evidence().semantic_history_drops,
            7,
            "trace={trace}"
        );
    }
}

#[test]
fn correction2_exit_without_fence_preserves_tail_and_pending_until_explicit_retirement() {
    for trace in [false, true] {
        let mut c = Consumer::new(trace, true);
        let fd = c.adapter.bind(100, 90);
        let mut pending = event(100, 90, 1);
        pending.rv = pkcs11_types::CkRv::PENDING.0;
        c.feed([event(100, 90, 0), pending]);
        c.adapter.set(&fd, Membership::Exited);
        assert!(c.tracker.poll_exited().is_empty());
        let mut tail = event(100, 90, 0);
        tail.session = 8;
        c.feed([tail]);
        assert_eq!(c.vector(), (2, 0, 0, 2, 2, 1));
        assert_eq!(c.state.semantic_evidence().semantic_history_drops, 0);
        // Explicit injected confirmation models the next owner's completed
        // fence, not a claim that this test implements a real ring cursor.
        let key = semantics::ProcessKey::history(1, 90, 0, 100);
        apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        apply_confirmed_retirement(&mut c.tracker, &mut c.state, key);
        assert_eq!(c.vector(), (2, 0, 2, 0, 2, 0));
        assert_eq!(c.adapter.0.borrow().queries, 0);
    }
}

// SYSPLAN residual F-15 (GREEN): the handoff note names the orphan PID
// plus the handoff state.
#[test]
fn handoff_note_names_orphan_pid_and_state() {
    let note = format_handoff_note(4242);
    assert!(note.contains("4242"), "{note:?}");
    assert!(note.contains("still running"), "{note:?}");
    assert!(note.contains("--kill-on-timeout"), "{note:?}");
}

// SYSPLAN residual F-17 (GREEN): the no-duration notice names the
// effective default cap, derived from the constant, not a copy.
#[test]
fn no_duration_notice_names_effective_default_cap() {
    let notice = no_duration_notice();
    assert!(
        notice.contains(&DEFAULT_TRACE_MAX_EVENTS.to_string()),
        "{notice:?}"
    );
    assert!(notice.contains("--max-events"), "{notice:?}");
}

#[test]
fn no_profile_duration_notice_says_it_captures_until_ctrl_c() {
    let notice = no_profile_duration_notice();
    assert!(
        notice.starts_with("p11scope: no --duration given; "),
        "{notice:?}"
    );
    assert!(
        notice.contains("profile captures until interrupted (Ctrl-C)"),
        "{notice:?}"
    );
    assert!(!notice.contains('\n'), "one line: {notice:?}");
}

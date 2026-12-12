//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Membership, acquire and retained oracle areas.
//!
//! Executes the real `parse_cgroup_membership`, the real
//! `acquire_endpoint_sample` (against a scripted source mirroring the
//! in-app test scaffolding) and the real retained backend wiring from
//! `cgroup_context.rs` (against stub pins; the pin primitives belong to
//! the identity::process port).

use crate::caller_metadata::acquisition::{
    MembershipSource, SampleRefusal, acquire_endpoint_sample,
};
use crate::caller_metadata::{CgroupMembership, parse_cgroup_membership};
use crate::codec::{self, get, get_or};
use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read};
use std::rc::Rc;
use std::time::{Duration, Instant};

pub fn fmt_membership(membership: CgroupMembership) -> String {
    let container = membership.container.map_or("-".to_owned(), |hint| {
        format!("{}:{:?}", hint.id.as_str(), hint.runtime)
    });
    let pod = membership
        .pod
        .map_or("-".to_owned(), |hint| hint.uid.as_str().to_owned());
    let reason = membership
        .reason
        .map_or("-".to_owned(), |r| format!("{r:?}"));
    format!(
        "st={:?} rs={reason} ct={container} pod={pod}",
        membership.status
    )
}

pub fn run_membership(input: &str) -> String {
    let bytes = codec::expand(input);
    let outcome = parse_cgroup_membership(&bytes);
    format!(
        "{} ilen={} isha={}",
        fmt_membership(outcome),
        bytes.len(),
        codec::hash8(&bytes)
    )
}

// ---------------------------------------------------------------------------
// Scripted acquire sources (scaffolding; the engine is the real one).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Liveness {
    Alive,
    Exited,
    Unknown,
}

#[derive(Clone)]
struct Shared {
    cancelled: Rc<Cell<bool>>,
    deadline: Rc<Cell<Instant>>,
    liveness: Rc<Cell<Liveness>>,
    live: Rc<Cell<usize>>,
    peak: Rc<Cell<usize>>,
    reads: Rc<Cell<usize>>,
}

impl Shared {
    fn new(deadline: Instant) -> Self {
        Self {
            cancelled: Rc::new(Cell::new(false)),
            deadline: Rc::new(Cell::new(deadline)),
            liveness: Rc::new(Cell::new(Liveness::Alive)),
            live: Rc::new(Cell::new(0)),
            peak: Rc::new(Cell::new(0)),
            reads: Rc::new(Cell::new(0)),
        }
    }
}

enum Step {
    Data(Option<usize>),
    Eof,
    Err,
    Cancel,
    Kill,
    Poison,
}

fn parse_steps(spec: &str) -> VecDeque<Step> {
    spec.split(',')
        .map(|token| {
            if token == "E" {
                Step::Eof
            } else if token == "X" {
                Step::Err
            } else if token == "C" {
                Step::Cancel
            } else if token == "K" {
                Step::Kill
            } else if token == "P" {
                Step::Poison
            } else if token == "D*" {
                Step::Data(None)
            } else if let Some(n) = token.strip_prefix('D') {
                Step::Data(Some(n.parse().expect("data step")))
            } else {
                panic!("bad step {token:?}")
            }
        })
        .collect()
}

struct ScriptedHandle {
    shared: Shared,
    data: Vec<u8>,
    cursor: usize,
    steps: VecDeque<Step>,
}

impl Drop for ScriptedHandle {
    fn drop(&mut self) {
        self.shared.live.set(self.shared.live.get() - 1);
    }
}

impl Read for ScriptedHandle {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.steps.pop_front() {
                None => panic!("scripted handle read past its steps"),
                Some(Step::Cancel) => self.shared.cancelled.set(true),
                Some(Step::Kill) => self.shared.liveness.set(Liveness::Exited),
                Some(Step::Poison) => self.shared.liveness.set(Liveness::Unknown),
                Some(Step::Err) => {
                    self.shared.reads.set(self.shared.reads.get() + 1);
                    return Err(std::io::Error::new(ErrorKind::Other, "scripted read error"));
                }
                Some(Step::Eof) => {
                    self.shared.reads.set(self.shared.reads.get() + 1);
                    return Ok(0);
                }
                Some(Step::Data(n)) => {
                    self.shared.reads.set(self.shared.reads.get() + 1);
                    let end = match n {
                        Some(n) => (self.cursor + n).min(self.data.len()),
                        None => self.data.len(),
                    };
                    let count = end.saturating_sub(self.cursor).min(out.len());
                    out[..count].copy_from_slice(&self.data[self.cursor..self.cursor + count]);
                    self.cursor += count;
                    return Ok(count);
                }
            }
        }
    }
}

struct ScriptedSource {
    shared: Shared,
    scripts: VecDeque<Option<(Vec<u8>, VecDeque<Step>)>>,
    opens: usize,
}

impl ScriptedSource {
    fn script(data: Vec<u8>, steps: VecDeque<Step>) -> Option<(Vec<u8>, VecDeque<Step>)> {
        Some((data, steps))
    }
}

impl MembershipSource for ScriptedSource {
    type Handle = ScriptedHandle;

    fn is_cancelled(&self) -> bool {
        self.shared.cancelled.get()
    }

    fn deadline(&self) -> Instant {
        self.shared.deadline.get()
    }

    fn check_original(&mut self) -> Result<(), SampleRefusal> {
        match self.shared.liveness.get() {
            Liveness::Alive => Ok(()),
            Liveness::Exited => Err(SampleRefusal::OriginalExited),
            Liveness::Unknown => Err(SampleRefusal::OriginalUnknown),
        }
    }

    fn open_membership(&mut self) -> Result<Self::Handle, SampleRefusal> {
        self.opens += 1;
        match self.scripts.pop_front() {
            Some(Some((data, steps))) => {
                self.shared.live.set(self.shared.live.get() + 1);
                let live = self.shared.live.get();
                if live > self.shared.peak.get() {
                    self.shared.peak.set(live);
                }
                Ok(ScriptedHandle {
                    shared: self.shared.clone(),
                    data,
                    cursor: 0,
                    steps,
                })
            }
            Some(None) => Err(SampleRefusal::MembershipOpenFailed),
            None => panic!("engine opened membership more often than scripted"),
        }
    }
}

fn parse_deadline(spec: &str) -> Instant {
    match spec {
        "far" => Instant::now() + Duration::from_secs(30),
        "past" => Instant::now() - Duration::from_secs(1),
        _ => panic!("bad deadline {spec:?}"),
    }
}

fn parse_liveness(spec: &str) -> Liveness {
    match spec {
        "alive" => Liveness::Alive,
        "exited" => Liveness::Exited,
        "unknown" => Liveness::Unknown,
        _ => panic!("bad liveness {spec:?}"),
    }
}

pub fn run_acquire(pairs: &[(String, String)]) -> String {
    let deadline = parse_deadline(get_or(pairs, "dl", "far"));
    let shared = Shared::new(deadline);
    shared
        .liveness
        .set(parse_liveness(get_or(pairs, "live", "alive")));
    if get_or(pairs, "cancel", "never") == "before" {
        shared.cancelled.set(true);
    }
    let open = |key: &str, data_key: &str, steps_key: &str| match get_or(pairs, key, "ok") {
        "ok" => ScriptedSource::script(
            codec::expand(get(pairs, data_key)),
            parse_steps(get_or(pairs, steps_key, "D*,E")),
        ),
        "fail" => None,
        other => panic!("bad {key} {other:?}"),
    };
    let mut source = ScriptedSource {
        shared: shared.clone(),
        scripts: VecDeque::from([open("open1", "d1", "r1"), open("open2", "d2", "r2")]),
        opens: 0,
    };
    let result = acquire_endpoint_sample(&mut source);
    assert_eq!(shared.live.get(), 0, "handles leak past the sample");
    let counters = format!(
        "opens={} reads={} peak={}",
        source.opens,
        shared.reads.get(),
        shared.peak.get()
    );
    match result {
        Ok(sample) => {
            assert!(sample.started <= sample.ended, "inverted sample interval");
            assert_eq!(
                format!("{:?}", sample.validity),
                "EndpointSampleOnly",
                "validity must stay endpoint-only"
            );
            assert_eq!(
                format!("{:?}", sample.numeric),
                "NamespaceUnresolved",
                "numeric provenance must stay absent"
            );
            format!("ok {} {counters}", fmt_membership(sample.membership))
        }
        Err(refusal) => format!("err={refusal:?} {counters}"),
    }
}

// ---------------------------------------------------------------------------
// Retained backend wiring (verbatim) over stub pins.
// ---------------------------------------------------------------------------

pub fn run_retained(pairs: &[(String, String)], root: &std::path::Path) -> String {
    use crate::retained_stub::{
        Liveness as PinLiveness, OpenScript, PidPin, ProcPin, ScriptOpen, open_count,
        reset_scenario, set_scenario,
    };
    let deadline = parse_deadline(get_or(pairs, "dl", "far"));
    let cancelled =
        std::sync::atomic::AtomicBool::new(get_or(pairs, "cancel", "never") == "before");
    let pin = match get_or(pairs, "pin", "alive") {
        "alive" => PinLiveness::Alive,
        "exited" => PinLiveness::Exited,
        "unknown" => PinLiveness::Unknown,
        other => panic!("bad pin {other:?}"),
    };
    reset_scenario();
    let dir = root.join(format!(
        "retained-{}-{}",
        std::process::id(),
        get(pairs, "case-x")
    ));
    let mode = get(pairs, "mode");
    if mode == "path" {
        std::fs::create_dir_all(&dir).expect("fixture dir");
        match get(pairs, "file") {
            spec if spec == "missing" => {}
            spec if spec == "dir" => {
                std::fs::create_dir(dir.join("cgroup")).expect("cgroup dir");
            }
            spec if spec == "noperm" => {
                std::fs::write(dir.join("cgroup"), b"0::/\n").expect("write");
                set_mode(&dir.join("cgroup"), 0);
            }
            spec => {
                let content = spec
                    .strip_prefix("present:")
                    .unwrap_or_else(|| panic!("bad file {spec:?}"));
                std::fs::write(dir.join("cgroup"), codec::expand(content)).expect("write");
            }
        }
        set_scenario(pin, OpenScript::Path);
    } else if mode == "script" {
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let open = |key: &str, data_key: &str| match get_or(pairs, key, "ok") {
            "ok" => ScriptOpen::Bytes(codec::expand(get(pairs, data_key))),
            "fail" => ScriptOpen::Fail,
            other => panic!("bad {key} {other:?}"),
        };
        set_scenario(
            pin,
            OpenScript::Script(vec![open("open1", "d1"), open("open2", "d2")]),
        );
    } else {
        panic!("bad mode {mode:?}");
    }
    let directory = std::fs::File::open(&dir).expect("open fixture dir");
    let proc_pin = ProcPin {
        directory,
        pin: PidPin,
        scope: std::marker::PhantomData,
    };
    let result = crate::retained_stub::context::acquire_retained_cgroup_sample(
        &proc_pin, &cancelled, deadline,
    );
    let outcome = match result {
        Ok(sample) => {
            assert!(sample.started <= sample.ended, "inverted sample interval");
            format!(
                "ok {} opens={}",
                fmt_membership(sample.membership),
                open_count()
            )
        }
        Err(refusal) => format!("err={refusal:?} opens={}", open_count()),
    };
    // Restore permissions so the fixture removes cleanly, then remove it.
    // Best-effort: missing-file cases have nothing to restore.
    if dir.join("cgroup").is_file() {
        set_mode(&dir.join("cgroup"), 0o644);
    }
    let _ = std::fs::remove_dir_all(&dir);
    outcome
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod fixture");
}

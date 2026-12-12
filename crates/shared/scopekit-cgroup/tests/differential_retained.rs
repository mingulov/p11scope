//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential test: the retained-backend corpus against the ported engine.
//!
//! `tests/corpus/retained.txt` was captured from the VERBATIM backend wiring
//! (`RetainedCgroupSource`, `acquire_retained_cgroup_sample`) over stub pins
//! (see `ORACLE.md`). The crate owns no `ProcPin` — pins belong to the
//! identity::process port — so this test replays the corpus through the
//! ported engine plus faithful test sources: real file-backed opens for
//! `mode=path` (present/missing/directory/unreadable members) with the
//! backend's 3-line liveness mapping, and scripted whole-content reads for
//! `mode=script`. Same outcomes, same open counts.
//!
//! `needs=nonroot` lines run in a `nobody` child process when the suite runs
//! as root (see `support/nobody.rs`); nothing is skipped.

#[path = "support/codec.rs"]
mod codec;
#[path = "support/nobody.rs"]
mod nobody;
#[path = "support/scripted.rs"]
mod scripted;

use scopekit_cgroup::acquire::{MembershipSource, SampleRefusal, acquire_endpoint_sample};
use scopekit_cgroup::membership::CgroupMembership;
use std::collections::VecDeque;
use std::time::Instant;

fn fmt_membership(membership: CgroupMembership) -> String {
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

struct FileSource {
    path: std::path::PathBuf,
    pin: scripted::Liveness,
    cancelled: bool,
    deadline: Instant,
    opens: usize,
}

impl MembershipSource for FileSource {
    type Handle = std::fs::File;

    fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    fn deadline(&self) -> Instant {
        self.deadline
    }

    /// The backend's mapping: alive proceeds, exited and unprovable liveness
    /// withhold without opening. Mirrors `RetainedCgroupSource::check_original`.
    fn check_original(&mut self) -> Result<(), SampleRefusal> {
        match self.pin {
            scripted::Liveness::Alive => Ok(()),
            scripted::Liveness::Exited => Err(SampleRefusal::OriginalExited),
            scripted::Liveness::Unknown => Err(SampleRefusal::OriginalUnknown),
        }
    }

    fn open_membership(&mut self) -> Result<std::fs::File, SampleRefusal> {
        self.opens += 1;
        std::fs::File::open(&self.path).map_err(|_| SampleRefusal::MembershipOpenFailed)
    }
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod fixture");
}

#[test]
fn retained_corpus_replays_through_ported_engine() {
    if nobody::rerun_as_nobody_unless("retained_corpus_replays_through_ported_engine") {
        return;
    }
    let text = include_str!("corpus/retained.txt");
    let mut replayed = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (input, recorded) = codec::split_line(line);
        let (case, pairs) = codec::parse_input(input, 'r');
        let deadline = scripted::parse_deadline(codec::get_or(&pairs, "dl", "far"));
        let cancelled = codec::get_or(&pairs, "cancel", "never") == "before";
        let pin = scripted::parse_liveness(codec::get_or(&pairs, "pin", "alive"));
        let fresh = match codec::get(&pairs, "mode") {
            "path" => {
                let dir = tempfile::tempdir().expect("fixture dir");
                match codec::get(&pairs, "file") {
                    spec if spec == "missing" => {}
                    spec if spec == "dir" => {
                        std::fs::create_dir(dir.path().join("cgroup")).expect("cgroup dir");
                    }
                    spec if spec == "noperm" => {
                        std::fs::write(dir.path().join("cgroup"), b"0::/\n").expect("write");
                        set_mode(&dir.path().join("cgroup"), 0);
                    }
                    spec => {
                        let content = spec
                            .strip_prefix("present:")
                            .unwrap_or_else(|| panic!("case {case}: bad file {spec:?}"));
                        std::fs::write(dir.path().join("cgroup"), codec::expand(content))
                            .expect("write");
                    }
                }
                let mut source = FileSource {
                    path: dir.path().join("cgroup"),
                    pin,
                    cancelled,
                    deadline,
                    opens: 0,
                };
                let result = acquire_endpoint_sample(&mut source);
                match result {
                    Ok(sample) => {
                        assert!(
                            sample.started <= sample.ended,
                            "case {case}: inverted sample interval"
                        );
                        format!(
                            "ok {} opens={}",
                            fmt_membership(sample.membership),
                            source.opens
                        )
                    }
                    Err(refusal) => format!("err={refusal:?} opens={}", source.opens),
                }
            }
            "script" => {
                let shared = scripted::Shared::new(deadline);
                shared.liveness.set(pin);
                shared.cancelled.set(cancelled);
                let open = |key: &str, data_key: &str| match codec::get_or(&pairs, key, "ok") {
                    "ok" => Some((
                        codec::expand(codec::get(&pairs, data_key)),
                        scripted::parse_steps("D*,E"),
                    )),
                    "fail" => None,
                    other => panic!("case {case}: bad {key} {other:?}"),
                };
                let mut source = scripted::ScriptedSource {
                    shared: shared.clone(),
                    scripts: VecDeque::from([open("open1", "d1"), open("open2", "d2")]),
                    opens: 0,
                };
                let result = acquire_endpoint_sample(&mut source);
                match result {
                    Ok(sample) => {
                        assert!(
                            sample.started <= sample.ended,
                            "case {case}: inverted sample interval"
                        );
                        format!(
                            "ok {} opens={}",
                            fmt_membership(sample.membership),
                            source.opens
                        )
                    }
                    Err(refusal) => format!("err={refusal:?} opens={}", source.opens),
                }
            }
            other => panic!("case {case}: bad mode {other:?}"),
        };
        assert_eq!(fresh, recorded, "retained case {case}");
        replayed += 1;
    }
    assert_eq!(replayed, 14, "every corpus vector must replay");
}

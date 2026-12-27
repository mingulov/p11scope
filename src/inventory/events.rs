//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! U0/D JSONL observation-event stream (amendment A1).
//!
//! Alongside the versioned snapshot JSON, an appendable JSONL stream
//! carries observation events for external observability/monitoring:
//! one JSON object per line, versioned as
//! `p11scope/inventory-events/v1` (see
//! `docs/schema/inventory-events-v1.md`). File transport with
//! size-based rotation and bounded retention; rotation and eviction
//! are explicit events, never silent loss.
//!
//! Privacy bounds and loss accounting apply EXACTLY as to snapshots:
//! events carry the same caller/module/edge/gap facts the snapshot
//! document carries (plus derived presentation states and bounded identity
//! context from that revision, never new
//! capture), and every dropped/rotated/evicted event is accounted in
//! a retained event. Edge records are change-driven and capped per
//! pass ([`EdgeEmitter`]); deferred ones are counted, never dropped.

use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
use crate::discovery::caller_registry::{CallerEvent, CallerId, ModuleId, UseCoverage};
use crate::discovery::engine::inventory_coordinator::PassReport;
use crate::inventory::{edge_json, render_json_from_presentation};
use crate::inventory_event_identity::{IdentityIndex, bounded_context, context_budget_caller};
use crate::inventory_present::GapView;
use crate::inventory_present::{
    Activity, Capture, EdgeView, InstanceSemanticView, InstanceView, Presence, Presentation,
    entry_sum,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::hash::BuildHasher as _;
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::sink::{SINK_POLL_SLICE, StdoutInner};

#[path = "events/stdout_sink.rs"]
mod stdout_sink;
use stdout_sink::*;
#[path = "events/rotation_files.rs"]
mod rotation_files;
#[path = "events/writer.rs"]
mod writer;
pub(crate) use rotation_files::is_rotation_name;
use rotation_files::*;
#[path = "events/payloads.rs"]
mod payloads;
pub(crate) use payloads::*;
#[path = "events/edge_emitter.rs"]
mod edge_emitter;
pub(crate) use edge_emitter::*;
#[path = "events/instance_emitter.rs"]
mod instance_emitter;
pub(crate) use instance_emitter::*;
#[path = "events/key_operation_emitter.rs"]
mod key_operation_emitter;
pub(crate) use key_operation_emitter::*;
#[path = "events/combined_dump.rs"]
mod combined_dump;
pub(crate) use combined_dump::*;
#[path = "events/status_payloads.rs"]
mod status_payloads;
pub(crate) use status_payloads::*;

/// The versioned event-stream schema id. Consumers dispatch on this
/// exact string; a new id means a new contract.
pub(crate) const EVENT_SCHEMA: &str = "p11scope/inventory-events/v1";

/// Default rotation threshold: start a new file once the current one
/// would exceed this many bytes.
pub(crate) const DEFAULT_ROTATE_BYTES: u64 = 1_048_576;
/// Default retention: the live file plus this many rotated files.
pub(crate) const DEFAULT_MAX_FILES: usize = 5;

/// Upper bound on the non-payload lines one rotation adds to a file: its
/// `rotated` marker and at most one `retention_evicted` record (file names
/// are at most 255 bytes, the rest is fixed text).
const ROTATION_OVERHEAD: u64 = 2048;

/// One retained rotated file: its rotation sequence, the event and
/// byte counts it carries, plus the transitively covered loss — the
/// evicted totals recorded by `retention_evicted` lines INSIDE this
/// file. Evicting a file whose records covered earlier evictions must
/// re-cover those counts, or the chain loses them silently.
#[derive(Debug, Clone)]
struct RetainedFile {
    seq: u64,
    events: u64,
    bytes: u64,
    covered_events: u64,
    covered_bytes: u64,
    /// Device and inode of the file rotated there.
    identity: (u64, u64),
}

/// Appendable JSONL event writer with rotation + bounded retention.
/// All writes go through [`EventWriter::append`]; rotation checks run
/// before every line, so no single event is ever split or silently
/// dropped. Flushed per event (SIGKILL-safe); synced on rotation and
/// finish. The stdout sink instead shares one bounded wait per commit
/// batch ([`EventWriter::begin_batch`]) and sheds with counters past
/// it; it never rotates.
pub(crate) struct EventWriter {
    path: PathBuf,
    sink: EventSink,
    /// The directory the live file was opened in (a file sink).
    directory: Option<File>,
    current_bytes: u64,
    events_in_file: u64,
    max_bytes: u64,
    max_files: usize,
    rotation_seq: u64,
    next_seq: u64,
    retained: VecDeque<RetainedFile>,
    rotations: u64,
    evicted_events: u64,
    evicted_bytes: u64,
    live_covered_events: u64,
    live_covered_bytes: u64,
    #[cfg(test)]
    pub(crate) fault: Option<EventFault>,
}

/// Failure injection belongs to one writer, never another parallel run.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct EventFault {
    pub(crate) kind: &'static str,
    pub(crate) final_pass_only: bool,
    pub(crate) after_ended: bool,
    pub(crate) attempts: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;

#[cfg(test)]
mod scoped_retirement_tests {
    use super::*;
    use crate::discovery::caller_registry::{ImageAuthority, RegistryLimits};
    use crate::discovery::inventory_workload::Harness;

    #[test]
    fn old_only_retirement_event_names_real_caller_without_a_successor() {
        let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
        harness.source().spawn(7, 500);
        let caller = harness
            .coordinator_mut()
            .adapter_mut()
            .admit(7, ImageAuthority::ScanPinned, 50)
            .unwrap();
        let events = harness
            .coordinator_mut()
            .adapter_mut()
            .exec_transition_scoped(caller, 100);
        harness
            .coordinator_mut()
            .apply_reconcile_events(&events, 100);
        harness.commit();
        let presentation = Presentation::capture(harness.coordinator(), "workload", 50, 100, 1);
        let event = caller_event_payload(&events[0], &IdentityIndex::new(&presentation));
        assert_eq!(event["event"], "retired");
        assert_eq!(event["caller"], caller.label());
        assert!(event["reason"].as_str().unwrap().contains("later image"));
        assert!(event.get("new").is_none());
        assert!(event["identity_context"]["caller"].is_object());
        assert_eq!(harness.coordinator().adapter().len(), 1);
        assert!(
            harness
                .coordinator()
                .adapter()
                .record(caller)
                .unwrap()
                .retired
        );
    }
}

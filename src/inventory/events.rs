//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
    layer_entry_totals,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::hash::BuildHasher as _;
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::sink::{SINK_POLL_SLICE, StdoutInner};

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
}

/// Where one [`EventWriter`] delivers its lines: a rotated file set,
/// or the inherited stdout (`--event-log -`) with bounded-wait shed.
enum EventSink {
    File(File),
    Stdout(StdoutEventSink),
}

/// The stdout event sink (`--event-log -`): every line goes to the
/// inherited stdout through the descriptor-safe transport
/// ([`crate::sink::stdout_transport_on_fd`]), never interleaved with
/// other stdout text (the runner refuses stdout rivals and moves the
/// human summary to stderr). A commit batch shares one bounded wait:
/// [`StdoutEventSink::begin_batch`] opens it, every line draws from
/// it, and a line that cannot be delivered in what remains is shed
/// and counted — never retried, never a stall. Shed lines keep their
/// consumed sequence numbers, so a slow or closed reader shows as seq
/// gaps accounted by `lost_lines`/`lost_bytes` (terminal `ended` and
/// the stderr notices), never as silent loss. A shed that leaves a
/// partial line repairs the framing with one newline before the next
/// line, so every delivered line still starts at a line boundary.
struct StdoutEventSink {
    inner: StdoutInner,
    budget: Duration,
    deadline: Option<Instant>,
    mid_line: bool,
    lost_lines: u64,
    lost_bytes: u64,
    reported_lines: u64,
    reported_bytes: u64,
    first_reason: Option<String>,
    first_kind: Option<&'static str>,
}

/// Why a stdout line shed: a stable machine label (the report's
/// `event_output.reason`) plus the human text for the stderr notice.
struct ShedReason {
    kind: &'static str,
    text: String,
}

impl ShedReason {
    fn new(kind: &'static str, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

/// One bounded line write: delivered whole, or shed with the count of
/// bytes that did land (a partial line needs its framing repaired).
enum LineOutcome {
    Delivered,
    Shed {
        delivered: usize,
        reason: ShedReason,
    },
}

impl StdoutEventSink {
    fn new(inner: StdoutInner, budget: Duration) -> Self {
        Self {
            inner,
            budget,
            deadline: None,
            mid_line: false,
            lost_lines: 0,
            lost_bytes: 0,
            reported_lines: 0,
            reported_bytes: 0,
            first_reason: None,
            first_kind: None,
        }
    }

    /// Open the bounded wait for one commit batch: every line of the
    /// batch draws from it, so a stalled reader stalls a batch by at
    /// most `budget` in total before lines start shedding with
    /// counters. Idempotent: each batch begins explicitly.
    fn begin_batch(&mut self) {
        // Overflow is unreachable (millisecond budgets), and fails
        // safe if it ever happens: a zero budget sheds, never stalls.
        let start = Instant::now();
        self.deadline = Some(start.checked_add(self.budget).unwrap_or(start));
    }

    fn remaining(&self) -> Duration {
        self.deadline
            .map(|end| end.saturating_duration_since(Instant::now()))
            .unwrap_or_default()
    }

    /// Deliver one complete line (trailing newline included), or shed
    /// and count it. Never fails: loss is accounting, not an error.
    fn write_line(&mut self, line: &[u8]) {
        if self.deadline.is_none() {
            self.begin_batch();
        }
        // A previously shed partial line must end before the next
        // line starts, or the two join into one corrupt line (whose
        // bytes would then be miscounted as delivered). While the
        // repair cannot land, this line sheds whole: its bytes never
        // land, so framing stays repairable on the next line. The
        // repair byte belongs to the already-counted partial line,
        // so only the reason is kept, never a second count.
        if self.mid_line {
            match self.write_bounded(b"\n") {
                LineOutcome::Delivered => self.mid_line = false,
                LineOutcome::Shed { reason, .. } => {
                    self.shed_whole(line.len(), reason);
                    return;
                }
            }
        }
        match self.write_bounded(line) {
            LineOutcome::Delivered => {}
            LineOutcome::Shed { delivered, reason } => {
                self.lost_lines = self.lost_lines.saturating_add(1);
                self.lost_bytes = self
                    .lost_bytes
                    .saturating_add(line.len().saturating_sub(delivered) as u64);
                self.mid_line = delivered > 0;
                self.note_reason(reason);
            }
        }
    }

    /// Count one line shed whole (its repair failed, so none of its
    /// bytes may land).
    fn shed_whole(&mut self, len: usize, reason: ShedReason) {
        self.lost_lines = self.lost_lines.saturating_add(1);
        self.lost_bytes = self.lost_bytes.saturating_add(len as u64);
        self.note_reason(reason);
    }

    /// Keep the first shed reason, text and label together.
    fn note_reason(&mut self, reason: ShedReason) {
        if self.first_reason.is_none() {
            self.first_reason = Some(reason.text);
            self.first_kind = Some(reason.kind);
        }
    }

    /// Write `rest` within the batch budget: nonblocking writes with
    /// sliced `poll` waits for room. A spent budget sheds the
    /// remainder (slow reader); a transport error sheds immediately
    /// without waiting (a closed reader never stalls). Readiness,
    /// timeouts and hangups never count as progress: only the next
    /// write reports the truth, so a dead peer still reads as
    /// broken pipe.
    fn write_bounded(&mut self, mut rest: &[u8]) -> LineOutcome {
        let mut delivered = 0usize;
        loop {
            if rest.is_empty() {
                return LineOutcome::Delivered;
            }
            match self.inner.write(rest) {
                Ok(0) => {
                    return LineOutcome::Shed {
                        delivered,
                        reason: ShedReason::new(
                            "zero_write",
                            "stdout accepted zero bytes from a nonempty line",
                        ),
                    };
                }
                Ok(wrote) => {
                    delivered += wrote;
                    rest = &rest[wrote..];
                    continue;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => {
                    return LineOutcome::Shed {
                        delivered,
                        reason: describe_write_error(&error),
                    };
                }
            }
            let remaining = self.remaining();
            if remaining.is_zero() {
                return LineOutcome::Shed {
                    delivered,
                    reason: ShedReason::new(
                        "slow_reader",
                        "slow reader: the batch bounded wait expired",
                    ),
                };
            }
            let slice = remaining.min(SINK_POLL_SLICE);
            // Ceiling milliseconds: a sub-millisecond remainder still
            // waits instead of spinning. The slice cap keeps the
            // conversion within poll's i32 range.
            let timeout = slice.as_nanos().div_ceil(1_000_000) as i32;
            let mut fd = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: poll only accesses this one initialized pollfd.
            let ready = unsafe { libc::poll(&raw mut fd, 1, timeout) };
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return LineOutcome::Shed {
                        delivered,
                        reason: describe_write_error(&error),
                    };
                }
                // A signal cut the slice short: the next write round
                // re-checks the budget, so an interrupting stall
                // still sheds on time.
            } else if fd.revents & libc::POLLNVAL != 0 {
                return LineOutcome::Shed {
                    delivered,
                    reason: ShedReason::new(
                        "invalid_descriptor",
                        "stdout descriptor became invalid",
                    ),
                };
            }
        }
    }

    /// Loss since the last call: the per-batch stderr delta. `None`
    /// when nothing new shed.
    fn take_loss_delta(&mut self) -> Option<(u64, u64)> {
        if self.lost_lines == self.reported_lines && self.lost_bytes == self.reported_bytes {
            return None;
        }
        let delta = (
            self.lost_lines.saturating_sub(self.reported_lines),
            self.lost_bytes.saturating_sub(self.reported_bytes),
        );
        self.reported_lines = self.lost_lines;
        self.reported_bytes = self.lost_bytes;
        Some(delta)
    }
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

impl EventWriter {
    /// Supply a real anonymous disk-file sink for producer controls. This
    /// bypasses no production filesystem gate: those have separate tests.
    /// Rotation is disabled; create/rename/eviction are not qualified here.
    #[cfg(test)]
    pub(crate) fn anonymous_test_sink(file: File) -> Self {
        Self {
            path: PathBuf::from("anonymous-producer-control"),
            sink: EventSink::File(file),
            current_bytes: 0,
            events_in_file: 0,
            max_bytes: u64::MAX,
            max_files: 1,
            rotation_seq: 0,
            next_seq: 0,
            retained: VecDeque::new(),
            rotations: 0,
            evicted_events: 0,
            evicted_bytes: 0,
            live_covered_events: 0,
            live_covered_bytes: 0,
            fault: None,
        }
    }

    /// Open (or truncate) the live stream file. `max_bytes` must be
    /// non-zero; `max_files` counts the live file plus retained
    /// rotations (minimum 1). Pre-existing `<path>.<N>` rotations are
    /// inventoried so this run's sequence never collides with a prior
    /// run's; prior files are never deleted here — only this run's
    /// retention enforcement evicts, and every eviction is an event.
    ///
    /// Hardening (B1): the live file opens with the `-o` policy
    /// ([`crate::output::create_private_stream`] + `begin`): the parent
    /// is retained without following a symlink, the final component is
    /// opened `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, a new file is `0600`, an
    /// existing target must be a regular file owned by the caller (or,
    /// after a handover, by the handover target) and is truncated and
    /// made `0600`. A symlink, FIFO, device, socket or
    /// directory at the name is refused with a clear error and left
    /// untouched. Difference from `-o` trace: the truncate happens here,
    /// at stream creation, because the event stream writes synchronously
    /// from the first `started` event (there is no attach-then-begin
    /// split); a stream that is created and never appended to still
    /// truncates. Rotation reopen uses the same helper; rotation renames
    /// and retention removals use the no-follow/no-clobber helpers below.
    pub(crate) fn create(path: &Path, max_bytes: u64, max_files: usize) -> Result<Self, String> {
        if max_bytes == 0 {
            return Err("event rotation threshold must be greater than zero".into());
        }
        let max_files = max_files.max(1);
        let rotation_seq = next_rotation_seq(path);
        let file = open_event_live_file(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            sink: EventSink::File(file),
            current_bytes: 0,
            events_in_file: 0,
            max_bytes,
            max_files,
            rotation_seq,
            next_seq: 0,
            retained: VecDeque::new(),
            rotations: 0,
            evicted_events: 0,
            evicted_bytes: 0,
            live_covered_events: 0,
            live_covered_bytes: 0,
            #[cfg(test)]
            fault: None,
        })
    }

    /// Open the stdout event sink (`--event-log -`) on the inherited
    /// fd 1 with one [`crate::sink::SINK_TICK_BUDGET`] bounded wait per
    /// commit batch.
    pub(crate) fn create_stdout() -> Result<Self, String> {
        Self::create_stdout_on_fd(1, crate::sink::SINK_TICK_BUDGET)
    }

    /// Open the stdout event sink (`--event-log -`) over any writer
    /// fd with an explicit batch budget: the same
    /// `p11scope/inventory-events/v1` lines, never rotated, with one
    /// bounded wait per commit batch and shed-with-counters past it.
    /// Tests drive pipes here; production passes fd 1 with
    /// [`crate::sink::SINK_TICK_BUDGET`]. Fails fast when the fd
    /// cannot be acquired at all: an unsupported type, a named FIFO
    /// with no reader (ENXIO on the non-blocking reopen), or a pipe
    /// or terminal the observer may not write (permission denied).
    /// An anonymous pipe whose reader is gone sheds every line with
    /// broken-pipe counters instead (already gone, or mid-run), and
    /// capture continues to its normal stop.
    pub(crate) fn create_stdout_on_fd(fd: RawFd, budget: Duration) -> Result<Self, String> {
        let inner = crate::sink::stdout_transport_on_fd(fd)
            .map_err(|error| format!("opening inventory event stream on stdout failed: {error}"))?;
        Ok(Self {
            path: PathBuf::from("-"),
            sink: EventSink::Stdout(StdoutEventSink::new(inner, budget)),
            current_bytes: 0,
            events_in_file: 0,
            max_bytes: u64::MAX,
            max_files: 1,
            rotation_seq: 0,
            next_seq: 0,
            retained: VecDeque::new(),
            rotations: 0,
            evicted_events: 0,
            evicted_bytes: 0,
            live_covered_events: 0,
            live_covered_bytes: 0,
            #[cfg(test)]
            fault: None,
        })
    }

    /// Whether this writer streams to stdout (`--event-log -`).
    pub(crate) fn is_stdout(&self) -> bool {
        matches!(self.sink, EventSink::Stdout(_))
    }

    /// Open the bounded wait for one commit batch on the stdout sink
    /// (a no-op for files, which flush per line). Every commit
    /// emitter begins its batch explicitly; the first append before
    /// any batch opens one implicit batch, while later appends
    /// outside a batch draw from the last batch's deadline (expired,
    /// so they shed immediately under backpressure). No production
    /// code appends outside a batch.
    pub(crate) fn begin_batch(&mut self) {
        if let EventSink::Stdout(stdout) = &mut self.sink {
            stdout.begin_batch();
        }
    }

    /// Stdout lines and line bytes shed so far (slow or closed
    /// reader); always zero for files.
    pub(crate) fn stdout_lost(&self) -> (u64, u64) {
        match &self.sink {
            EventSink::File(_) => (0, 0),
            EventSink::Stdout(stdout) => (stdout.lost_lines, stdout.lost_bytes),
        }
    }

    /// The first stdout shed reason (slow reader, broken pipe, ...);
    /// `None` for files and while nothing shed.
    pub(crate) fn stdout_loss_reason(&self) -> Option<&str> {
        match &self.sink {
            EventSink::File(_) => None,
            EventSink::Stdout(stdout) => stdout.first_reason.as_deref(),
        }
    }

    /// The stable label of the first stdout shed reason
    /// (`broken_pipe`, `slow_reader`, ...); `None` for files and while
    /// nothing shed.
    pub(crate) fn stdout_loss_kind(&self) -> Option<&'static str> {
        match &self.sink {
            EventSink::File(_) => None,
            EventSink::Stdout(stdout) => stdout.first_kind,
        }
    }

    /// Stdout loss since the last call: the per-batch stderr delta.
    /// `None` for files and when nothing new shed.
    pub(crate) fn take_stdout_loss_delta(&mut self) -> Option<(u64, u64)> {
        match &mut self.sink {
            EventSink::File(_) => None,
            EventSink::Stdout(stdout) => stdout.take_loss_delta(),
        }
    }

    /// Append one event line: `{"schema","seq","at_ns","kind","event"}`.
    /// Stdout lines join the current commit batch
    /// ([`EventWriter::begin_batch`]); the first append before any
    /// batch opens one implicit batch, while later appends outside a
    /// batch draw from the last batch's expired deadline.
    pub(crate) fn append(
        &mut self,
        kind: &str,
        payload: serde_json::Value,
        at_ns: u64,
    ) -> Result<(), String> {
        self.append_sized(kind, payload, at_ns).map(|_| ())
    }

    /// [`EventWriter::append`], returning the line's length in bytes. The
    /// line lands in the live file, generation [`EventWriter::generation`].
    pub(crate) fn append_sized(
        &mut self,
        kind: &str,
        payload: serde_json::Value,
        at_ns: u64,
    ) -> Result<u64, String> {
        #[cfg(test)]
        if let Some(fault) = &self.fault {
            fault.attempts.borrow_mut().push(kind.to_string());
            if !fault.after_ended
                && fault.kind == kind
                && (!fault.final_pass_only || payload["final"] == true)
            {
                return Err(format!("injected {kind} append failure"));
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let line = serde_json::json!({
            "schema": EVENT_SCHEMA,
            "seq": seq,
            "at_ns": at_ns,
            "kind": kind,
            "event": payload,
        });
        let mut bytes = serde_json::to_vec(&line)
            .map_err(|error| format!("encoding {kind} event failed: {error}"))?;
        bytes.push(b'\n');
        if matches!(self.sink, EventSink::File(_)) {
            self.rotate_if_needed(bytes.len() as u64)?;
        }
        match &mut self.sink {
            EventSink::File(file) => {
                file.write_all(&bytes)
                    .map_err(|error| format!("writing {kind} event failed: {error}"))?;
                file.flush()
                    .map_err(|error| format!("flushing {kind} event failed: {error}"))?;
            }
            // Stdout never errors on transport loss: the sink sheds
            // and counts, and capture continues.
            EventSink::Stdout(stdout) => stdout.write_line(&bytes),
        }
        self.current_bytes = self.current_bytes.saturating_add(bytes.len() as u64);
        self.events_in_file = self.events_in_file.saturating_add(1);
        Ok(bytes.len() as u64)
    }

    /// The exact length of the line [`EventWriter::append`] would write
    /// next for this event (seq, envelope and trailing newline included).
    pub(crate) fn line_len(&self, kind: &str, payload: &serde_json::Value, at_ns: u64) -> u64 {
        let line = serde_json::json!({
            "schema": EVENT_SCHEMA,
            "seq": self.next_seq,
            "at_ns": at_ns,
            "kind": kind,
            "event": payload,
        });
        line.to_string().len() as u64 + 1
    }

    /// The live file's generation: how many times this run's stream
    /// rotated. A line appended now belongs to this generation.
    pub(crate) fn generation(&self) -> u64 {
        self.rotations
    }

    /// The oldest generation still retained on disk: a line of an older
    /// generation was evicted (and accounted in `retention_evicted`).
    pub(crate) fn oldest_generation(&self) -> u64 {
        self.rotations.saturating_sub(self.retained.len() as u64)
    }

    /// Rotate now if a tail of `bytes` would not fit the live file, so
    /// that tail (`ended`) can no longer rotate (unless `bytes` exceeds
    /// what a fresh file holds); see [`EventWriter::oldest_generation_after`].
    pub(crate) fn reserve(&mut self, bytes: u64) -> Result<(), String> {
        self.rotate_if_needed(bytes)
    }

    /// The oldest generation still retained once a line of `incoming` bytes
    /// is appended: one generation later when that line would rotate a full
    /// retained set.
    pub(crate) fn oldest_generation_after(&self, incoming: u64) -> u64 {
        if self.events_in_file > 0 && self.current_bytes.saturating_add(incoming) > self.max_bytes {
            let retained = (self.retained.len() + 1).min(self.max_files - 1) as u64;
            self.rotations.saturating_add(1).saturating_sub(retained)
        } else {
            self.oldest_generation()
        }
    }

    /// Bytes of one contiguous run of lines that retention is guaranteed
    /// to keep, whatever the live file holds when the run starts: the
    /// `max_files - 1` files the run can fill after its first one, each
    /// holding at least `max_bytes - largest_line - ROTATION_OVERHEAD`
    /// bytes of it (a file rotates only when the next line does not fit;
    /// its rotation marker and eviction record take the rest). Zero when
    /// only the live file is kept.
    pub(crate) fn contiguous_capacity(&self, largest_line: u64) -> u64 {
        let per_file = self
            .max_bytes
            .saturating_sub(largest_line.saturating_add(ROTATION_OVERHEAD));
        (self.max_files as u64 - 1).saturating_mul(per_file)
    }

    /// Write the terminal `ended` event, flush, and sync the live
    /// file. The stdout sink writes `ended` through the same
    /// shed-with-counters path instead (itself possibly shed) and
    /// never syncs; its `ended` carries the `stdout_lost` totals for
    /// lines shed before it (its own delivery is covered by the
    /// stderr notices and the exit status instead). `ended` gets its
    /// own fresh batch, so a sweep that consumed the completion
    /// budget cannot shed it without waiting (a no-op for files).
    pub(crate) fn finish(&mut self, payload: serde_json::Value, at_ns: u64) -> Result<(), String> {
        let mut payload = self.project_ended_payload(payload, at_ns);
        if let EventSink::Stdout(stdout) = &self.sink {
            payload["stdout_lost"] = serde_json::json!({
                "lines": stdout.lost_lines,
                "bytes": stdout.lost_bytes,
            });
        }
        self.begin_batch();
        self.append("ended", payload, at_ns)?;
        #[cfg(test)]
        if let Some(fault) = &self.fault
            && fault.after_ended
        {
            return Err("injected event stream sync failure".into());
        }
        match &mut self.sink {
            EventSink::File(file) => file.sync_all().map_err(|error| {
                format!(
                    "syncing event stream {} failed: {error}",
                    self.path.display()
                )
            }),
            EventSink::Stdout(_) => Ok(()),
        }
    }

    /// Account for the one rotation an `ended` append can cause, without
    /// changing writer state. Start from current totals so an already
    /// projected payload cannot force a rotation that its real totals avoid.
    /// Synthetic terminal payloads without a stream object retain their shape.
    fn project_ended_payload(
        &self,
        mut payload: serde_json::Value,
        at_ns: u64,
    ) -> serde_json::Value {
        if !payload
            .get("stream")
            .is_some_and(serde_json::Value::is_object)
        {
            return payload;
        }
        let mut rotations = self.rotations;
        let mut evicted_events = self.evicted_events;
        let mut evicted_bytes = self.evicted_bytes;
        for (field, value) in [
            ("rotations", rotations),
            ("evicted_events", evicted_events),
            ("evicted_bytes", evicted_bytes),
        ] {
            payload["stream"][field] = value.into();
        }
        let incoming = self.line_len("ended", &payload, at_ns);
        if self.events_in_file > 0 && self.current_bytes.saturating_add(incoming) > self.max_bytes {
            rotations = rotations.saturating_add(1);
            if self.retained.len().saturating_add(1) >= self.max_files {
                let (events, bytes) = self
                    .retained
                    .front()
                    .map_or((self.events_in_file, self.current_bytes), |oldest| {
                        (oldest.events, oldest.bytes)
                    });
                evicted_events = evicted_events.saturating_add(events);
                evicted_bytes = evicted_bytes.saturating_add(bytes);
            }
            for (field, value) in [
                ("rotations", rotations),
                ("evicted_events", evicted_events),
                ("evicted_bytes", evicted_bytes),
            ] {
                payload["stream"][field] = value.into();
            }
        }
        payload
    }

    /// Rotation + retention state for tests and the `ended` payload.
    pub(crate) fn rotations(&self) -> u64 {
        self.rotations
    }

    pub(crate) fn evicted_events(&self) -> u64 {
        self.evicted_events
    }

    pub(crate) fn evicted_bytes(&self) -> u64 {
        self.evicted_bytes
    }

    /// Bytes in the live file (tests fill it to a boundary).
    #[cfg(test)]
    pub(crate) fn live_bytes(&self) -> u64 {
        self.current_bytes
    }

    /// Events in the live file (tests assert rotation boundaries).
    #[cfg(test)]
    pub(crate) fn live_events(&self) -> u64 {
        self.events_in_file
    }

    fn rotate_if_needed(&mut self, incoming_len: u64) -> Result<(), String> {
        // Stdout is never rotated; its max_bytes is u64::MAX either way.
        if matches!(self.sink, EventSink::Stdout(_)) {
            return Ok(());
        }
        if self.events_in_file > 0
            && self.current_bytes.saturating_add(incoming_len) > self.max_bytes
        {
            self.rotate()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<(), String> {
        let EventSink::File(file) = &mut self.sink else {
            return Err("internal error: rotation on a stdout event stream".into());
        };
        file.flush()
            .map_err(|error| format!("flushing event stream before rotation failed: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("syncing event stream before rotation failed: {error}"))?;
        let seq = self.rotation_seq;
        self.rotation_seq = self.rotation_seq.saturating_add(1);
        let rotated_name = rotated_path(&self.path, seq);
        rename_live_to_rotated(&self.path, &rotated_name)?;
        self.retained.push_back(RetainedFile {
            seq,
            events: self.events_in_file,
            bytes: self.current_bytes,
            covered_events: self.live_covered_events,
            covered_bytes: self.live_covered_bytes,
        });
        self.live_covered_events = 0;
        self.live_covered_bytes = 0;
        self.rotations = self.rotations.saturating_add(1);
        *file = open_event_live_file(&self.path).map_err(|error| {
            format!(
                "opening rotated event stream {} failed: {error}",
                self.path.display()
            )
        })?;
        self.current_bytes = 0;
        self.events_in_file = 0;
        // The rotation marker is the new file's first line: the
        // boundary is explicit, never silent.
        let marker = serde_json::json!({
            "prior_file": rotated_name
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            "prior_events": self.retained.back().map(|file| file.events).unwrap_or(0),
            "prior_bytes": self.retained.back().map(|file| file.bytes).unwrap_or(0),
            "rotation_seq": seq,
        });
        // The marker is small; a degenerate `max_bytes` below one line
        // still fits exactly one event per file (the `events_in_file >
        // 0` guard above prevents a rotate loop).
        let line = serde_json::json!({
            "schema": EVENT_SCHEMA,
            "seq": self.next_seq,
            "at_ns": crate::discovery::caller_registry::now_ns(),
            "kind": "rotated",
            "event": marker,
        });
        self.next_seq = self.next_seq.saturating_add(1);
        let mut bytes = serde_json::to_vec(&line)
            .map_err(|error| format!("encoding rotation marker failed: {error}"))?;
        bytes.push(b'\n');
        let EventSink::File(file) = &mut self.sink else {
            return Err("internal error: rotation on a stdout event stream".into());
        };
        file.write_all(&bytes)
            .map_err(|error| format!("writing rotation marker failed: {error}"))?;
        file.flush()
            .map_err(|error| format!("flushing rotation marker failed: {error}"))?;
        self.current_bytes = self.current_bytes.saturating_add(bytes.len() as u64);
        self.events_in_file = self.events_in_file.saturating_add(1);
        self.enforce_retention()
    }

    /// Delete oldest rotations past the bound, accounting every
    /// evicted event in a retained `retention_evicted` event. The
    /// record covers the deleted file's own lines PLUS the earlier
    /// evictions its inner records had covered — the chain re-covers
    /// transitively, so no loss drops silently however deep it runs.
    /// The cumulative footer totals, though, take only the deleted
    /// file's OWN lines/bytes: the covered counts were already added
    /// when those earlier files were deleted, and adding them again
    /// would count every covered line twice (Sol F5).
    fn enforce_retention(&mut self) -> Result<(), String> {
        while self.retained.len() + 1 > self.max_files {
            let Some(oldest) = self.retained.pop_front() else {
                break;
            };
            let victim = rotated_path(&self.path, oldest.seq);
            remove_retained_file(&victim)?;
            let total_events = oldest.events.saturating_add(oldest.covered_events);
            let total_bytes = oldest.bytes.saturating_add(oldest.covered_bytes);
            self.evicted_events = self.evicted_events.saturating_add(oldest.events);
            self.evicted_bytes = self.evicted_bytes.saturating_add(oldest.bytes);
            self.live_covered_events = self.live_covered_events.saturating_add(total_events);
            self.live_covered_bytes = self.live_covered_bytes.saturating_add(total_bytes);
            let payload = serde_json::json!({
                "evicted_file": victim
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                "evicted_events": oldest.events,
                "evicted_bytes": oldest.bytes,
                "covered_events": oldest.covered_events,
                "covered_bytes": oldest.covered_bytes,
                "reason": format!(
                    "retention keeps at most {} files; the oldest rotation was deleted and its events (plus the earlier evictions its records covered) are accounted here, not silently lost",
                    self.max_files,
                ),
            });
            let line = serde_json::json!({
                "schema": EVENT_SCHEMA,
                "seq": self.next_seq,
                "at_ns": crate::discovery::caller_registry::now_ns(),
                "kind": "retention_evicted",
                "event": payload,
            });
            self.next_seq = self.next_seq.saturating_add(1);
            let mut bytes = serde_json::to_vec(&line)
                .map_err(|error| format!("encoding retention event failed: {error}"))?;
            bytes.push(b'\n');
            let EventSink::File(file) = &mut self.sink else {
                return Err("internal error: retention on a stdout event stream".into());
            };
            file.write_all(&bytes)
                .map_err(|error| format!("writing retention event failed: {error}"))?;
            file.flush()
                .map_err(|error| format!("flushing retention event failed: {error}"))?;
            self.current_bytes = self.current_bytes.saturating_add(bytes.len() as u64);
            self.events_in_file = self.events_in_file.saturating_add(1);
        }
        Ok(())
    }
}

/// Name a stdout transport failure for the shed accounting: a
/// closed reader reads as broken pipe, never a bare errno.
fn describe_write_error(error: &std::io::Error) -> ShedReason {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        return ShedReason::new("broken_pipe", "broken pipe: the stdout reader closed");
    }
    ShedReason::new("write_error", format!("stdout write failed: {error}"))
}

fn rotated_path(live: &Path, seq: u64) -> PathBuf {
    let mut name = live
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "events.jsonl".to_string());
    name.push('.');
    name.push_str(&seq.to_string());
    live.with_file_name(name)
}

/// Continue the rotation sequence past any prior run's files so two
/// runs sharing one directory never collide on a rotated name.
fn next_rotation_seq(live: &Path) -> u64 {
    let parent = live.parent().unwrap_or_else(|| Path::new("."));
    let prefix = live
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut max: Option<u64> = None;
    let Ok(entries) = std::fs::read_dir(parent) else {
        return 1;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix(prefix.as_str()) else {
            continue;
        };
        let Some(number) = suffix.strip_prefix('.') else {
            continue;
        };
        if let Ok(seq) = number.parse::<u64>() {
            max = Some(max.map_or(seq, |best| best.max(seq)));
        }
    }
    max.map_or(1, |best| best.saturating_add(1))
}

/// Open (or truncate) the live event file with the `-o` hardening. See
/// [`EventWriter::create`] for the policy and its one documented
/// difference (immediate truncate).
fn open_event_live_file(path: &Path) -> Result<File, String> {
    let stream =
        crate::output::create_private_stream(path).map_err(|error| open_failed(path, error))?;
    stream.begin().map_err(|error| open_failed(path, error))
}

/// The refusal for a failed event-stream open. When the name holds a
/// target the stream must never touch, the kind is named explicitly —
/// a symlink, FIFO, socket, device or directory — instead of surfacing
/// the bare errno (`ELOOP`, `ENXIO`) the hardened open failed with.
/// Advisory only: the open itself is the enforcement, so a name that
/// raced past this check is still refused by `O_NOFOLLOW`/ownership.
fn open_failed(path: &Path, error: String) -> String {
    if let Some(kind) = existing_target_kind(path) {
        format!(
            "refusing to open event stream {}: it is {kind}; leaving it as it was ({error})",
            path.display()
        )
    } else {
        format!("opening event stream {} failed: {error}", path.display())
    }
}

/// What the failed open found at the name, when it found a target the
/// stream must never touch. Kind names match `-o`
/// (`output::check_final_name`).
fn existing_target_kind(path: &Path) -> Option<&'static str> {
    use std::os::unix::fs::FileTypeExt as _;
    let kind = std::fs::symlink_metadata(path).ok()?.file_type();
    if kind.is_symlink() {
        Some("a symbolic link")
    } else if kind.is_fifo() {
        Some("a FIFO")
    } else if kind.is_socket() {
        Some("a socket")
    } else if kind.is_char_device() {
        Some("a character device")
    } else if kind.is_block_device() {
        Some("a block device")
    } else if kind.is_dir() {
        Some("a directory")
    } else {
        None
    }
}

/// Rename the live file to its rotated name without following or
/// clobbering a planted entry. The sequence is fresh
/// ([`next_rotation_seq`] skips prior files), so anything at the target
/// is a race or an attack: refuse it. The rename itself uses
/// `RENAME_NOREPLACE` so a name that appears between the check and the
/// rename is not replaced either.
fn rename_live_to_rotated(live: &Path, rotated: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(rotated) {
        Ok(_) => {
            return Err(format!(
                "rotating event stream {} to {} failed: target exists; refusing to replace it",
                live.display(),
                rotated.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "checking rotation target {} failed: {error}",
                rotated.display()
            ));
        }
    }
    match rename_noreplace(live, rotated) {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => Err(format!(
            "rotating event stream {} to {} failed: target appeared during rotation; refusing to replace it",
            live.display(),
            rotated.display()
        )),
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
            // Filesystem without RENAME_NOREPLACE: re-check, then plain
            // rename. The remaining check-then-rename window needs write
            // access to a parent the live-file open already trusted.
            match std::fs::symlink_metadata(rotated) {
                Ok(_) => Err(format!(
                    "rotating event stream {} to {} failed: target exists; refusing to replace it",
                    live.display(),
                    rotated.display()
                )),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::rename(live, rotated).map_err(|error| {
                        format!(
                            "rotating event stream {} to {} failed: {error}",
                            live.display(),
                            rotated.display()
                        )
                    })
                }
                Err(error) => Err(format!(
                    "checking rotation target {} failed: {error}",
                    rotated.display()
                )),
            }
        }
        Err(error) => Err(format!(
            "rotating event stream {} to {} failed: {error}",
            live.display(),
            rotated.display()
        )),
    }
}

/// `renameat2(..., RENAME_NOREPLACE)` on paths, so a libc without the
/// wrapper still links. EEXIST when the new name exists; EINVAL when the
/// filesystem does not support the flag.
fn rename_noreplace(old: &Path, new: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let old = std::ffi::CString::new(old.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    let new = std::ffi::CString::new(new.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    // SAFETY: both names are NUL-terminated C strings that outlive the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether a retained victim owned by `owner` is evicted: the
/// caller's own, or — as root — one this run handed over, to the sudo
/// invoker or to the explicit `--output-owner`. Gids play no role.
fn eviction_handover_accepts(
    owner: u32,
    current: u32,
    sudo: Option<u32>,
    named: Option<u32>,
) -> bool {
    owner == current || (current == 0 && (Some(owner) == sudo || Some(owner) == named))
}

/// Remove one retention victim without following a symlink. The victim
/// must be a regular file owned by the caller — anything this run
/// rotated there was — or, after a handover, by the handover target;
/// otherwise it is refused and left as it was. A missing file is
/// already evicted.
fn remove_retained_file(victim: &Path) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(victim) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "evicting retained event file {} failed: {error}",
                victim.display()
            ));
        }
    };
    if !metadata.is_file() {
        return Err(format!(
            "refusing to evict retained event file {}: not a regular file; refusing to remove it",
            victim.display()
        ));
    }
    {
        use std::os::unix::fs::MetadataExt as _;
        let owner = metadata.uid();
        let current = unsafe { libc::geteuid() } as u32;
        // Rotations this run handed over are evicted like the caller's
        // own; anything else keeps the refusal. Victims are always this
        // run's rotations, whose ownership follows the live file.
        let sudo = crate::output::sudo_invoker().map(|(uid, _)| uid);
        let named = crate::output::output_owner().map(|(uid, _)| uid);
        if !eviction_handover_accepts(owner, current, sudo, named) {
            return Err(format!(
                "refusing to evict retained event file {}: owned by uid {owner}; refusing to remove it",
                victim.display()
            ));
        }
    }
    match std::fs::remove_file(victim) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "evicting retained event file {} failed: {error}",
            victim.display()
        )),
    }
}

/// The `started` payload: scope, clock, and enforced limits.
pub(crate) fn started_payload(
    scope_label: &str,
    started_ns: u64,
    presentation: &Presentation,
) -> serde_json::Value {
    serde_json::json!({
        "scope": scope_label,
        "clock": {
            "basis": crate::discovery::caller_registry::CLOCK_BASIS,
            "unit": crate::discovery::caller_registry::CLOCK_UNIT,
        },
        "started_ns": started_ns,
        "caller_metadata": presentation.caller_metadata.summary.json(),
        "limits": {
            "callers": presentation.budgets.callers_limit,
            "modules": presentation.budgets.modules_limit,
            "edges": presentation.budgets.edges_limit,
            "endpoints": presentation.budgets.endpoints_limit,
            "inventory_endpoints": presentation.budgets.inventory_endpoints_limit,
            "inventory_attach_modules": presentation.budgets.inventory_modules_limit,
            "semantic_state": presentation.budgets.semantic_limit,
            "instance_semantic_resources": presentation.budgets.instance_semantic_resources.charges.limit_bytes,
            "retained_history": presentation.budgets.retained_limit,
        },
    })
}

/// One [`CallerEvent`] as a stream payload: admissions, retirements,
/// and failures with the same budget shape snapshot gaps carry.
pub(crate) fn caller_event_payload(
    event: &CallerEvent,
    identities: &IdentityIndex<'_>,
) -> serde_json::Value {
    let mut payload = match event {
        CallerEvent::Admitted { id } => serde_json::json!({
            "event": "admitted",
            "caller": id.label(),
        }),
        CallerEvent::Exited { id, reason } => serde_json::json!({
            "event": "exited",
            "caller": id.label(),
            "reason": reason,
        }),
        CallerEvent::Retired { id, reason } => serde_json::json!({
            "event": "retired",
            "caller": id.label(),
            "reason": reason,
        }),
        CallerEvent::ExecRetired { old, new } => serde_json::json!({
            "event": "exec_retired",
            "old": old.label(),
            "new": new.label(),
        }),
        CallerEvent::Reused { old, new } => serde_json::json!({
            "event": "reused",
            "old": old.label(),
            "new": new.label(),
        }),
        CallerEvent::AdmitFailed {
            pid,
            reason,
            budget,
        } => serde_json::json!({
            "event": "admit_failed",
            "pid": pid,
            "reason": reason,
            "budget": budget.map(|refusal| serde_json::json!({
                "resource": refusal.resource,
                "limit": refusal.limit,
                "requested": refusal.requested,
            })).unwrap_or(serde_json::Value::Null),
        }),
    };
    let context = match event {
        CallerEvent::Admitted { id }
        | CallerEvent::Exited { id, .. }
        | CallerEvent::Retired { id, .. } => serde_json::json!({
            "version": 1,
            "caller": identities.caller_context(*id),
        }),
        CallerEvent::ExecRetired { old, new } | CallerEvent::Reused { old, new } => {
            serde_json::json!({
                "version": 1,
                "old": identities.caller_context(*old),
                "new": identities.caller_context(*new),
            })
        }
        CallerEvent::AdmitFailed { .. } => return payload,
    };
    payload["identity_context"] = bounded_context(context, || match event {
        CallerEvent::Admitted { id }
        | CallerEvent::Exited { id, .. }
        | CallerEvent::Retired { id, .. } => serde_json::json!({
            "version": 1,
            "caller": context_budget_caller(*id),
        }),
        CallerEvent::ExecRetired { old, new } | CallerEvent::Reused { old, new } => {
            serde_json::json!({
                "version": 1,
                "old": context_budget_caller(*old),
                "new": context_budget_caller(*new),
            })
        }
        CallerEvent::AdmitFailed { .. } => {
            unreachable!("admission failure has no identity context")
        }
    });
    payload
}

/// Emit one full presentation as snapshot-equivalent events: every
/// caller, module, edge (with its presentation states), and gap, in
/// document order. Gap events carry the IDENTICAL subject/reason/
/// budget the snapshot gaps carry — a refused capture produces stream
/// gaps identical in meaning to snapshot gaps. Test-gated: production
/// emits incrementally per pass; tests replay whole snapshots through
/// here for equivalence and rotation accounting. Edges and gaps go
/// through the production emitters ([`EdgeEmitter`], [`GapEmitter`]).
#[cfg(test)]
pub(crate) fn emit_snapshot_as_events(
    writer: &mut EventWriter,
    presentation: &Presentation,
    at_ns: u64,
) -> Result<(), String> {
    // One bounded stdout wait for the whole replay (a no-op for files).
    writer.begin_batch();
    let document = render_json_from_presentation(presentation);
    for caller in document["callers"].as_array().expect("callers array") {
        writer.append("caller_observed", caller.clone(), at_ns)?;
    }
    for module in document["modules"].as_array().expect("modules array") {
        writer.append("module_observed", module.clone(), at_ns)?;
    }
    // H2 snapshot equivalence only. H3 owns bounded incremental delivery and
    // the retention-aware final sweep before ended.
    for instance in &presentation.instances {
        writer.append(
            "instance_observed",
            crate::inventory::instance_json(instance),
            at_ns,
        )?;
    }
    for edge in &presentation.semantic_edges {
        writer.append(
            "semantic_edge_observed",
            crate::inventory::instance_semantic_json(edge),
            at_ns,
        )?;
    }
    // H9 snapshot equivalence: every projection row as its cumulative
    // event, straight from the shared presentation (no digest state —
    // whole-snapshot replay is exact by construction).
    for (_, kind, payload) in projection_row_events(&presentation.object_observations) {
        writer.append(kind, payload, at_ns)?;
    }
    EdgeEmitter::new().sweep(
        writer,
        &presentation.edges,
        &IdentityIndex::new(presentation),
        presentation.budgets.edges_limit,
        at_ns,
        0,
    )?;
    GapEmitter::new().emit(writer, &presentation.gaps, true, at_ns)?;
    writer.append(
        "snapshot",
        serde_json::json!({
            "scope": presentation.scope_label,
            "passes": presentation.passes,
            "budgets": document["budgets"].clone(),
            "gaps_suppressed": presentation.gaps_suppressed,
            "object_observations": document["object_observations"].clone(),
        }),
        at_ns,
    )
}

/// One edge as an `edge_observed` payload: the snapshot `edges[]` entry
/// verbatim plus the three derived presentation states the
/// dashboard renders from the same view (`presence`, `capture`,
/// `activity`) and reviewed compact identity context — never new capture.
pub(crate) fn edge_payload(edge: &EdgeView, identities: &IdentityIndex<'_>) -> serde_json::Value {
    let mut payload = edge_json(edge);
    payload["presence"] = serde_json::Value::from(edge.presence.label());
    payload["capture"] = serde_json::Value::from(edge.capture.label());
    payload["activity"] = serde_json::Value::from(edge.activity.label());
    payload["identity_context"] = identities.edge_context(edge);
    payload
}

/// The most `edge_observed` records one pass (or the native stop's
/// commit) writes; the rest wait, counted in `edge_events_deferred`.
pub(crate) const EDGE_EVENTS_PER_PASS: usize = 4096;

/// How often a count change that is not a class change may emit per
/// edge (C7 C4, D-C7-5): at most one record per edge per 10 s, with
/// the latest count. Class changes (including bucket jumps) still go
/// out at once; the final sweep stays exact.
pub(crate) const EDGE_COUNT_EMIT_INTERVAL_NS: u64 = 10_000_000_000;

/// Bytes the mid-run refresh condition reserves for the lines that end a
/// stream after a contiguous copy of every edge (the sweep itself uses the
/// measured `ended` size).
pub(crate) const DUMP_TAIL_RESERVE: u64 = 8192;

/// Slack added to the `ended` line's measured size when reserving its
/// room: its envelope plus digits that may still grow (counts, `seq`).
pub(crate) const ENDED_TAIL_SLACK: u64 = 256;

/// Per-edge slack on a dump's size estimate: a record's `seq` and `at_ns`
/// digits may grow between its last write and the dump.
const DUMP_LINE_SLACK: u64 = 32;

type EdgeKey = (CallerId, ModuleId);

/// The classes whose change makes an edge due mid-run: its entries
/// (count by power-of-two bucket, so a busy counter costs O(log calls)
/// records, plus saturation, in-flight and the observation label), its
/// full usage coverage, and the presence, capture and activity states.
/// Compact identity changes are checked separately from this edge class.
/// Activity is read from the presentation the stream is given, which must
/// be the classic whole-run-window one (the dashboard display's trailing
/// window is for frames only). Anything else (mapping instants,
/// semantics) reaches the stream with the next record or the exact sweep
/// before `ended`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EdgeClass {
    entries_bucket: u32,
    entries_saturated: bool,
    entries_in_flight: bool,
    entries_observation: &'static str,
    coverage: UseCoverage,
    presence: Presence,
    capture: Capture,
    activity: Activity,
}

impl EdgeClass {
    fn of(edge: &EdgeView) -> Self {
        Self {
            entries_bucket: edge.entry_count.checked_ilog2().map_or(0, |log| log + 1),
            entries_saturated: edge.entry_saturated,
            entries_in_flight: edge.entry_in_flight,
            entries_observation: edge.entry_observation,
            coverage: edge.coverage.clone(),
            presence: edge.presence,
            capture: edge.capture,
            activity: edge.activity,
        }
    }
}

/// What the stream last carried for one edge: its class and identity digest,
/// a 128-bit keyed
/// digest of the exact payload (the sweep's comparison), where and
/// how large that record is (the retention checks), and the count and
/// instant it carried (the 10 s count cadence: every record carries
/// the latest count, so every record resets it).
#[derive(Debug)]
struct EdgeDigest {
    class: EdgeClass,
    identity: (u64, u64),
    exact: (u64, u64),
    generation: u64,
    bytes: u64,
    emitted_count: u64,
    emitted_ns: u64,
}

/// One pass's edge output: records written and records still waiting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EdgeEmission {
    pub emitted: usize,
    pub deferred: usize,
}

/// The final sweep's output: records written, and edges whose last record
/// is no longer retained on disk (0 unless retention could not hold them).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EdgeSweep {
    pub emitted: usize,
    /// An upper bound, taken for a tail of the reserved size; the exact
    /// count for the real `ended` line is [`EdgeEmitter::settle_ended`]'s.
    pub unretained: usize,
    /// Whether the sweep wrote a contiguous copy of every edge.
    pub dumped: bool,
}

/// The single place `edge_observed` records are written (DR-C5-EDGE).
/// **Every emitter that appends edge records (the per-pass emitter, the
/// stop-time emitter, the final sweep before `ended`, the snapshot sync
/// emitter) must call [`EdgeEmitter`]; never append `edge_observed`
/// directly**, or the replayed stream diverges from the snapshot.
///
/// Per pass ([`EdgeEmitter::emit`]) an edge is due when it is new, when
/// its [`EdgeClass`] or compact identity differs from the last record, when
/// its count drifted past the last carried count and the 10 s count
/// cadence expired ([`EDGE_COUNT_EMIT_INTERVAL_NS`]), or when retention
/// evicted its last record while the edges' records fit the retention
/// ([`EdgeEmitter::fits`]). Due edges queue in arrival order; at most
/// `EDGE_EVENTS_PER_PASS` records go out per pass, each with the edge's
/// current payload, and the rest stay queued (FIFO, so a deferred edge
/// is never starved) and are counted as deferred.
///
/// The sweep ([`EdgeEmitter::sweep`]), made once before `ended` on every
/// clean termination, writes every edge whose exact payload differs from
/// its last record, or whose last record was evicted, uncapped (bounded by
/// the edge limit). If its own lines rotated a needed record out, it
/// writes one contiguous dump of every edge when that provably fits the
/// retention, and reports any edge still without a retained record. So the
/// last retained record per (caller, module) equals the snapshot's
/// `edges[]` entry plus its three derived states whenever the sweep reports
/// none unretained. A stream that was cut short has no `ended`; its last
/// records may lag the run's end.
///
/// Memory: one digest per edge, bounded by the registry's edge limit
/// (32,768 by default). An edge past that bound (unreachable while the
/// registry enforces the same limit) keeps no digest and is treated as
/// always changed: it over-emits, never under-emits.
#[derive(Debug)]
pub(crate) struct EdgeEmitter {
    digests: HashMap<EdgeKey, EdgeDigest>,
    queue: VecDeque<EdgeKey>,
    queued: HashSet<EdgeKey>,
    per_pass: usize,
    /// Sum of `bytes` over `digests`: the size of one copy of every
    /// tracked edge's last record.
    carried_bytes: u64,
    /// The largest edge record line written so far.
    largest_line: u64,
    keys: (std::hash::RandomState, std::hash::RandomState),
}

impl Default for EdgeEmitter {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeEmitter {
    pub(crate) fn new() -> Self {
        Self::with_cap(EDGE_EVENTS_PER_PASS)
    }

    /// An emitter with its own per-pass record cap (tests).
    pub(crate) fn with_cap(per_pass: usize) -> Self {
        Self {
            digests: HashMap::new(),
            queue: VecDeque::new(),
            queued: HashSet::new(),
            per_pass,
            carried_bytes: 0,
            largest_line: 0,
            keys: (std::hash::RandomState::new(), std::hash::RandomState::new()),
        }
    }

    /// Edges holding a digest (at most the edge limit).
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.tracked_len()
    }

    /// Tracked edges (the combined retention dump's slack bound).
    pub(crate) fn tracked_len(&self) -> usize {
        self.digests.len()
    }

    /// One copy of every tracked edge's last record, in bytes (the
    /// combined retention dump's size bound).
    pub(crate) fn carried_bytes(&self) -> u64 {
        self.carried_bytes
    }

    /// Whether this edge has a written record: digests insert on
    /// write, so membership proves the stream carried it at least
    /// once. The departed fold only folds streamed edges, so a
    /// folded edge is never stream-silent.
    pub(crate) fn has_record(&self, caller: CallerId, module: ModuleId) -> bool {
        self.digests.contains_key(&(caller, module))
    }

    /// Whether the stream carries this edge's terminal payload: a
    /// record exists, no update waits in the FIFO, and the carried
    /// record's exact payload equals the current row. The departed
    /// fold gates on this, never on [`Self::has_record`] alone: a
    /// stale carried digest with a queued exit revision must keep
    /// its row until the queued revision lands.
    pub(crate) fn terminal_published(
        &self,
        caller: CallerId,
        module: ModuleId,
        edge: &EdgeView,
        identities: &IdentityIndex<'_>,
    ) -> bool {
        let key = (caller, module);
        !self.queued.contains(&key)
            && self
                .digests
                .get(&key)
                .is_some_and(|digest| digest.exact == self.digest(&edge_payload(edge, identities)))
    }

    /// Drop a folded edge's digest and queued keys: its rows left the
    /// snapshot, so no later emission may reference it and its bytes
    /// leave the retention bound. Queued keys drop silently (their
    /// emission would have skipped the missing row anyway).
    pub(crate) fn forget(&mut self, caller: CallerId, module: ModuleId) {
        if let Some(digest) = self.digests.remove(&(caller, module)) {
            self.carried_bytes = self.carried_bytes.saturating_sub(digest.bytes);
        }
        if self.queued.remove(&(caller, module)) {
            self.queue.retain(|key| *key != (caller, module));
        }
    }

    /// The largest edge record line written so far.
    pub(crate) fn largest_line(&self) -> u64 {
        self.largest_line
    }

    /// One contiguous copy of every edge, in `edges` order. The final
    /// retention dump's edge half; the caller already proved it fits.
    pub(crate) fn dump_all(
        &mut self,
        writer: &mut EventWriter,
        edges: &[EdgeView],
        identities: &IdentityIndex<'_>,
        limit: usize,
        at_ns: u64,
    ) -> Result<usize, String> {
        let mut emitted = 0;
        for edge in edges {
            self.write(writer, edge, edge_payload(edge, identities), limit, at_ns)?;
            emitted += 1;
        }
        Ok(emitted)
    }

    fn digest(&self, payload: &serde_json::Value) -> (u64, u64) {
        let bytes = payload.to_string();
        (
            self.keys.0.hash_one(bytes.as_bytes()),
            self.keys.1.hash_one(bytes.as_bytes()),
        )
    }

    /// Whether one contiguous copy of every tracked edge's record, plus
    /// a tail of at most [`DUMP_TAIL_RESERVE`] bytes, is guaranteed to
    /// survive retention (the mid-run refresh condition).
    fn fits(&self, writer: &EventWriter) -> bool {
        self.fits_with_tail(writer, DUMP_TAIL_RESERVE)
    }

    /// [`EdgeEmitter::fits`] for a known tail of `tail` bytes (the sweep's
    /// dump, followed by `reserve(tail)` and then only that tail).
    fn fits_with_tail(&self, writer: &EventWriter, tail: u64) -> bool {
        let slack = DUMP_LINE_SLACK.saturating_mul(self.digests.len() as u64);
        let dump = self
            .carried_bytes
            .saturating_add(slack)
            .saturating_add(tail);
        dump <= writer.contiguous_capacity(self.largest_line.saturating_add(DUMP_LINE_SLACK))
    }

    /// Whether `key`'s last record is gone from disk.
    fn evicted(&self, key: &EdgeKey, writer: &EventWriter) -> bool {
        self.evicted_before(key, writer.oldest_generation())
    }

    /// Whether `key`'s last record is older than generation `oldest`.
    fn evicted_before(&self, key: &EdgeKey, oldest: u64) -> bool {
        self.digests
            .get(key)
            .is_some_and(|digest| digest.generation < oldest)
    }

    /// Whether the edge's count drifted past its last carried count and
    /// the 10 s cadence expired: due with the latest count. Counts only
    /// move up, so drift is one-sided; a record older than `at_ns`
    /// (scripted time running backwards) never qualifies.
    fn count_due(digest: &EdgeDigest, edge: &EdgeView, at_ns: u64) -> bool {
        edge.entry_count != digest.emitted_count
            && at_ns.saturating_sub(digest.emitted_ns) >= EDGE_COUNT_EMIT_INTERVAL_NS
    }

    /// Write one record and remember it, within `limit`.
    fn write(
        &mut self,
        writer: &mut EventWriter,
        edge: &EdgeView,
        payload: serde_json::Value,
        limit: usize,
        at_ns: u64,
    ) -> Result<(), String> {
        let exact = self.digest(&payload);
        let identity = self.digest(&payload["identity_context"]);
        let bytes = writer.append_sized("edge_observed", payload, at_ns)?;
        self.largest_line = self.largest_line.max(bytes);
        let key = (edge.caller, edge.module);
        if !self.digests.contains_key(&key) && self.digests.len() >= limit {
            return Ok(());
        }
        let digest = EdgeDigest {
            class: EdgeClass::of(edge),
            identity,
            exact,
            generation: writer.generation(),
            bytes,
            emitted_count: edge.entry_count,
            emitted_ns: at_ns,
        };
        self.carried_bytes = self.carried_bytes.saturating_add(bytes);
        if let Some(old) = self.digests.insert(key, digest) {
            self.carried_bytes = self.carried_bytes.saturating_sub(old.bytes);
        }
        Ok(())
    }

    /// One pass: queue every new, class/identity-changed, count-due or (while
    /// the records fit the retention) evicted edge, then write up to the
    /// per-pass cap from the queue's head. `edges` is the presentation's
    /// (sorted by (caller, module)); `limit` its edge limit.
    pub(crate) fn emit(
        &mut self,
        writer: &mut EventWriter,
        edges: &[EdgeView],
        identities: &IdentityIndex<'_>,
        limit: usize,
        at_ns: u64,
    ) -> Result<EdgeEmission, String> {
        let refresh = self.fits(writer);
        for edge in edges {
            let key = (edge.caller, edge.module);
            if self.queued.contains(&key) {
                continue;
            }
            let due = match self.digests.get(&key) {
                None => true,
                Some(digest) => {
                    digest.class != EdgeClass::of(edge)
                        || digest.identity != self.digest(&identities.edge_context(edge))
                        || (refresh && digest.generation < writer.oldest_generation())
                        || Self::count_due(digest, edge, at_ns)
                }
            };
            if due {
                self.queue.push_back(key);
                self.queued.insert(key);
            }
        }
        let mut emitted = 0;
        while emitted < self.per_pass {
            let Some(key) = self.queue.pop_front() else {
                break;
            };
            self.queued.remove(&key);
            let Ok(position) = edges.binary_search_by_key(&key, |edge| (edge.caller, edge.module))
            else {
                continue;
            };
            let edge = &edges[position];
            // A change that reverted while it waited is already carried,
            // unless its record has since been evicted.
            if self.digests.get(&key).is_some_and(|digest| {
                digest.class == EdgeClass::of(edge)
                    && edge.entry_count == digest.emitted_count
                    && digest.identity == self.digest(&identities.edge_context(edge))
            }) && !self.evicted(&key, writer)
            {
                continue;
            }
            self.write(writer, edge, edge_payload(edge, identities), limit, at_ns)?;
            emitted += 1;
        }
        Ok(EdgeEmission {
            emitted,
            deferred: self.queue.len(),
        })
    }

    /// The exact sweep before `ended`: every edge whose payload differs
    /// from its last record, or whose last record was evicted (or that was
    /// never carried), in `edges` order, uncapped. Room for the `tail`
    /// bytes still to come (the `ended` line) is then reserved, so a
    /// rotation that tail would cause happens here, before the count. If a
    /// needed record was rotated out, one contiguous dump of every edge
    /// follows when it, plus the tail, provably fits the retention. The
    /// returned
    /// `unretained` is final for a tail of at most `tail` bytes: it counts
    /// the edges whose last record will not be retained once that tail is
    /// written. Clears the deferred queue.
    pub(crate) fn sweep(
        &mut self,
        writer: &mut EventWriter,
        edges: &[EdgeView],
        identities: &IdentityIndex<'_>,
        limit: usize,
        at_ns: u64,
        tail: u64,
    ) -> Result<EdgeSweep, String> {
        self.queue.clear();
        self.queued.clear();
        let mut emitted = 0;
        for edge in edges {
            let key = (edge.caller, edge.module);
            let payload = edge_payload(edge, identities);
            let carried = self.digests.get(&key).is_some_and(|digest| {
                digest.exact == self.digest(&payload)
                    && digest.generation >= writer.oldest_generation()
            });
            if carried {
                continue;
            }
            self.write(writer, edge, payload, limit, at_ns)?;
            emitted += 1;
        }
        writer.reserve(tail)?;
        let dumped =
            self.unretained_after(writer, edges, tail) > 0 && self.fits_with_tail(writer, tail);
        if dumped {
            emitted += self.dump_all(writer, edges, identities, limit, at_ns)?;
            // No second reserve: the fit bound already holds the tail.
        }
        Ok(EdgeSweep {
            emitted,
            unretained: self.unretained_after(writer, edges, tail),
            dumped,
        })
    }

    /// Edges whose last record will not be retained once one more line of
    /// `incoming` bytes is appended.
    pub(crate) fn unretained_after(
        &self,
        writer: &EventWriter,
        edges: &[EdgeView],
        incoming: u64,
    ) -> usize {
        let oldest = writer.oldest_generation_after(incoming);
        edges
            .iter()
            .filter(|edge| self.evicted_before(&(edge.caller, edge.module), oldest))
            .count()
    }

    /// The exact `ended` payload and its `edges_unretained` (review R2-1).
    /// `ended(count)` builds the payload carrying `count`; the count is
    /// recomputed for that payload's exact line length until it is stable.
    /// Starting from the sweep's `estimate` (taken for the reserved tail,
    /// at least as long as any real `ended` line) the count can only fall,
    /// and a longer count never shortens the line, so this converges to a
    /// count that is exact for the line actually written. Production
    /// settles through [`settle_ended_combined`]; the edge-only form
    /// stays for the margin tests.
    #[cfg(test)]
    pub(crate) fn settle_ended(
        &self,
        writer: &EventWriter,
        edges: &[EdgeView],
        estimate: usize,
        at_ns: u64,
        ended: impl Fn(usize) -> serde_json::Value,
    ) -> (usize, serde_json::Value) {
        let mut count = estimate;
        for _ in 0..=edges.len() + 1 {
            let payload = writer.project_ended_payload(ended(count), at_ns);
            let exact =
                self.unretained_after(writer, edges, writer.line_len("ended", &payload, at_ns));
            if exact == count {
                return (count, payload);
            }
            count = exact;
        }
        unreachable!("the unretained count converges within edges + 1 steps")
    }
}

/// The most `instance_observed` plus `semantic_edge_observed` records
/// one pass (or the native stop's commit) writes under the single
/// shared per-publication quota; the rest wait, counted in
/// `instance_events_deferred` and `semantic_edge_events_deferred`.
pub(crate) const INSTANCE_EVENTS_PER_PASS: usize = 4096;

/// One pass's instance output: records written and records still
/// waiting, per kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InstanceEmission {
    pub instance_emitted: usize,
    pub instance_deferred: usize,
    pub edge_emitted: usize,
    pub edge_deferred: usize,
}

/// The final sweep's instance output: records written per kind. The
/// caller settles retention for all three kinds together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InstanceSweep {
    pub instance_emitted: usize,
    pub edge_emitted: usize,
}

/// Which of one instance's two rows a queue entry serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum InstanceKind {
    Instance,
    Edge,
}

/// What the stream last carried for one row: a 128-bit keyed digest
/// of the exact payload (the sweep's comparison) plus where and how
/// large that record is (the retention checks).
#[derive(Debug, Clone, Copy)]
struct CarriedRow {
    exact: (u64, u64),
    generation: u64,
    bytes: u64,
}

/// What the stream last carried for one instance: each kind's last
/// record plus its separate dirty flag. A set flag means the row
/// differs from its last carried record (or was never carried); a
/// row that changes again while it waits keeps its single queue
/// place and emits its current payload when served.
#[derive(Debug, Default)]
struct InstanceDigest {
    instance: Option<CarriedRow>,
    edge: Option<CarriedRow>,
    instance_dirty: bool,
    edge_dirty: bool,
}

/// The single place `instance_observed` and `semantic_edge_observed`
/// records are written. **Every emitter that appends instance records
/// must call [`InstanceEmitter`]; never append either kind directly**,
/// or the replayed stream diverges from the snapshot.
///
/// One bounded tracked record per H2 instance with separate dirty
/// flags for the two kinds; FIFO service under the one shared
/// [`INSTANCE_EVENTS_PER_PASS`] quota. Rows serialize through H2's
/// snapshot serializers verbatim. A row that changes again while it
/// waits keeps its single queue place and emits its current payload
/// when served, so deferred updates are never lost. Retention reuses
/// the [`EventWriter`] generations every other emitter uses.
///
/// Memory: one digest per instance, bounded by the registry's
/// instance limit (4,096). A row past that bound (unreachable while
/// the registry enforces the same limit) keeps no digest and is
/// treated as always changed: it over-emits, never under-emits.
#[derive(Debug)]
pub(crate) struct InstanceEmitter {
    digests: HashMap<RegistryInstanceId, InstanceDigest>,
    queue: VecDeque<(RegistryInstanceId, InstanceKind)>,
    queued: HashSet<(RegistryInstanceId, InstanceKind)>,
    per_pass: usize,
    /// Sum of `bytes` over every carried row of both kinds.
    carried_bytes: u64,
    /// The largest instance record line written so far.
    largest_line: u64,
    keys: (std::hash::RandomState, std::hash::RandomState),
}

impl Default for InstanceEmitter {
    fn default() -> Self {
        Self::new()
    }
}

impl InstanceEmitter {
    pub(crate) fn new() -> Self {
        Self::with_cap(INSTANCE_EVENTS_PER_PASS)
    }

    /// An emitter with its own shared per-pass record cap (tests).
    pub(crate) fn with_cap(per_pass: usize) -> Self {
        Self {
            digests: HashMap::new(),
            queue: VecDeque::new(),
            queued: HashSet::new(),
            per_pass,
            carried_bytes: 0,
            largest_line: 0,
            keys: (std::hash::RandomState::new(), std::hash::RandomState::new()),
        }
    }

    /// Instances holding a digest (at most the instance limit).
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.tracked_len()
    }

    /// Tracked instances (the combined retention dump's slack bound).
    pub(crate) fn tracked_len(&self) -> usize {
        self.digests.len()
    }

    /// Whether this instance has a written record of both rows: digests
    /// insert on track (queued, not written), so only carried slots
    /// prove the stream carried each row at least once. The departed
    /// fold only folds streamed instances, so a folded instance is
    /// never stream-silent.
    pub(crate) fn has_record(&self, id: RegistryInstanceId) -> bool {
        self.digests
            .get(&id)
            .is_some_and(|digest| digest.instance.is_some() && digest.edge.is_some())
    }

    /// Whether the stream carries this instance's terminal payloads:
    /// neither row waits in the FIFO and both carried slots' exact
    /// payloads equal the current rows. The departed fold gates on
    /// this, never on [`Self::has_record`] alone: a stale carried
    /// row with a queued terminal revision must keep its caller.
    pub(crate) fn terminal_published(
        &self,
        id: RegistryInstanceId,
        instance: &InstanceView,
        edge: &InstanceSemanticView,
    ) -> bool {
        !self.queued.contains(&(id, InstanceKind::Instance))
            && !self.queued.contains(&(id, InstanceKind::Edge))
            && self.digests.get(&id).is_some_and(|digest| {
                digest.instance.as_ref().is_some_and(|row| {
                    row.exact == self.digest(&crate::inventory::instance_json(instance))
                }) && digest.edge.as_ref().is_some_and(|row| {
                    row.exact == self.digest(&crate::inventory::instance_semantic_json(edge))
                })
            })
    }

    /// Drop a folded instance's digest and queued keys: its rows left
    /// the snapshot, so no later emission may reference it and its
    /// bytes leave the retention bound.
    pub(crate) fn forget(&mut self, id: RegistryInstanceId) {
        if let Some(digest) = self.digests.remove(&id) {
            let bytes = digest
                .instance
                .as_ref()
                .map_or(0, |row| row.bytes)
                .saturating_add(digest.edge.as_ref().map_or(0, |row| row.bytes));
            self.carried_bytes = self.carried_bytes.saturating_sub(bytes);
        }
        for kind in [InstanceKind::Instance, InstanceKind::Edge] {
            if self.queued.remove(&(id, kind)) {
                self.queue.retain(|key| *key != (id, kind));
            }
        }
    }

    fn digest(&self, payload: &serde_json::Value) -> (u64, u64) {
        let bytes = payload.to_string();
        (
            self.keys.0.hash_one(bytes.as_bytes()),
            self.keys.1.hash_one(bytes.as_bytes()),
        )
    }

    /// Whether one contiguous copy of every tracked instance row, plus
    /// a tail of at most [`DUMP_TAIL_RESERVE`] bytes, is guaranteed to
    /// survive retention (the mid-run refresh condition).
    fn fits(&self, writer: &EventWriter) -> bool {
        let slack = DUMP_LINE_SLACK.saturating_mul(self.digests.len() as u64);
        let dump = self
            .carried_bytes
            .saturating_add(slack)
            .saturating_add(DUMP_TAIL_RESERVE);
        dump <= writer.contiguous_capacity(self.largest_line.saturating_add(DUMP_LINE_SLACK))
    }

    /// Mark one row dirty and queue it unless it already waits. A row
    /// that changes again while queued keeps its single place; its
    /// flag stays set until the current payload is written. Rows past
    /// the digest bound queue without a digest (the always-changed
    /// path); the queue stays input-bounded, as the registry bounds
    /// the presentation.
    fn mark(
        &mut self,
        id: RegistryInstanceId,
        kind: InstanceKind,
        dirty: bool,
        limit: usize,
    ) -> bool {
        if let Some(digest) = self.digests.get_mut(&id) {
            let flag = match kind {
                InstanceKind::Instance => &mut digest.instance_dirty,
                InstanceKind::Edge => &mut digest.edge_dirty,
            };
            *flag = dirty;
        } else if dirty && self.digests.len() < limit {
            let mut digest = InstanceDigest::default();
            let flag = match kind {
                InstanceKind::Instance => &mut digest.instance_dirty,
                InstanceKind::Edge => &mut digest.edge_dirty,
            };
            *flag = dirty;
            self.digests.insert(id, digest);
        }
        if dirty && self.queued.insert((id, kind)) {
            self.queue.push_back((id, kind));
            return true;
        }
        false
    }

    /// Write one record and remember it, within `limit`.
    fn write(
        &mut self,
        writer: &mut EventWriter,
        id: RegistryInstanceId,
        kind: InstanceKind,
        payload: serde_json::Value,
        limit: usize,
        at_ns: u64,
    ) -> Result<(), String> {
        let exact = self.digest(&payload);
        let name = match kind {
            InstanceKind::Instance => "instance_observed",
            InstanceKind::Edge => "semantic_edge_observed",
        };
        let bytes = writer.append_sized(name, payload, at_ns)?;
        self.largest_line = self.largest_line.max(bytes);
        if !self.digests.contains_key(&id) && self.digests.len() >= limit {
            return Ok(());
        }
        let carried = CarriedRow {
            exact,
            generation: writer.generation(),
            bytes,
        };
        self.carried_bytes = self.carried_bytes.saturating_add(bytes);
        let digest = self.digests.entry(id).or_default();
        let slot = match kind {
            InstanceKind::Instance => &mut digest.instance,
            InstanceKind::Edge => &mut digest.edge,
        };
        if let Some(old) = slot.replace(carried) {
            self.carried_bytes = self.carried_bytes.saturating_sub(old.bytes);
        }
        match kind {
            InstanceKind::Instance => digest.instance_dirty = false,
            InstanceKind::Edge => digest.edge_dirty = false,
        }
        Ok(())
    }

    /// Whether one row is due: new, changed, or (while the records fit
    /// the retention) evicted. Marks its dirty flag either way.
    fn due(
        &mut self,
        writer: &EventWriter,
        id: RegistryInstanceId,
        kind: InstanceKind,
        payload: &serde_json::Value,
        refresh: bool,
        limit: usize,
    ) -> bool {
        let exact = self.digest(payload);
        let due = match self.digests.get(&id) {
            None => true,
            Some(digest) => {
                let carried = match kind {
                    InstanceKind::Instance => &digest.instance,
                    InstanceKind::Edge => &digest.edge,
                };
                match carried {
                    None => true,
                    Some(carried) => {
                        carried.exact != exact
                            || (refresh && carried.generation < writer.oldest_generation())
                    }
                }
            }
        };
        self.mark(id, kind, due, limit);
        due
    }

    /// One pass: queue every new, changed or (while the records fit
    /// the retention) evicted row of either kind — instances first,
    /// then semantic edges, each in presentation order — then write up
    /// to the shared per-pass cap from the queue's head, FIFO, each
    /// with the row's current payload.
    pub(crate) fn emit(
        &mut self,
        writer: &mut EventWriter,
        instances: &[InstanceView],
        edges: &[InstanceSemanticView],
        limit: usize,
        at_ns: u64,
    ) -> Result<InstanceEmission, String> {
        let refresh = self.fits(writer);
        for row in instances {
            if self.queued.contains(&(row.id, InstanceKind::Instance)) {
                // Still waiting: refresh its dirty flag against the
                // current payload so a change is never lost, but keep
                // its single queue place.
                let payload = crate::inventory::instance_json(row);
                self.due(
                    writer,
                    row.id,
                    InstanceKind::Instance,
                    &payload,
                    refresh,
                    limit,
                );
                continue;
            }
            let payload = crate::inventory::instance_json(row);
            self.due(
                writer,
                row.id,
                InstanceKind::Instance,
                &payload,
                refresh,
                limit,
            );
        }
        for row in edges {
            if self.queued.contains(&(row.instance, InstanceKind::Edge)) {
                let payload = crate::inventory::instance_semantic_json(row);
                self.due(
                    writer,
                    row.instance,
                    InstanceKind::Edge,
                    &payload,
                    refresh,
                    limit,
                );
                continue;
            }
            let payload = crate::inventory::instance_semantic_json(row);
            self.due(
                writer,
                row.instance,
                InstanceKind::Edge,
                &payload,
                refresh,
                limit,
            );
        }
        let mut emission = InstanceEmission::default();
        while emission.instance_emitted + emission.edge_emitted < self.per_pass {
            let Some((id, kind)) = self.queue.pop_front() else {
                break;
            };
            self.queued.remove(&(id, kind));
            // A change that reverted while it waited is already carried,
            // unless its record has since been evicted.
            let current = match kind {
                InstanceKind::Instance => instances
                    .binary_search_by_key(&id, |row| row.id)
                    .ok()
                    .map(|at| crate::inventory::instance_json(&instances[at])),
                InstanceKind::Edge => edges
                    .binary_search_by_key(&id, |row| row.instance)
                    .ok()
                    .map(|at| crate::inventory::instance_semantic_json(&edges[at])),
            };
            let Some(payload) = current else {
                continue;
            };
            let exact = self.digest(&payload);
            if self.digests.get(&id).is_some_and(|digest| {
                let carried = match kind {
                    InstanceKind::Instance => &digest.instance,
                    InstanceKind::Edge => &digest.edge,
                };
                carried.is_some_and(|carried| {
                    carried.exact == exact && carried.generation >= writer.oldest_generation()
                })
            }) {
                self.mark(id, kind, false, limit);
                continue;
            }
            self.write(writer, id, kind, payload, limit, at_ns)?;
            match kind {
                InstanceKind::Instance => emission.instance_emitted += 1,
                InstanceKind::Edge => emission.edge_emitted += 1,
            }
        }
        for (_, kind) in &self.queue {
            match kind {
                InstanceKind::Instance => emission.instance_deferred += 1,
                InstanceKind::Edge => emission.edge_deferred += 1,
            }
        }
        Ok(emission)
    }

    /// The exact sweep before `ended`: every row whose payload differs
    /// from its last record, or whose last record was evicted (or that
    /// was never carried), in presentation order, uncapped. Clears the
    /// deferred queue. The caller reserves the tail and settles all
    /// three kinds together.
    pub(crate) fn sweep_exact(
        &mut self,
        writer: &mut EventWriter,
        instances: &[InstanceView],
        edges: &[InstanceSemanticView],
        limit: usize,
        at_ns: u64,
    ) -> Result<InstanceSweep, String> {
        self.queue.clear();
        self.queued.clear();
        let mut swept = InstanceSweep::default();
        for row in instances {
            let payload = crate::inventory::instance_json(row);
            let carried = self.digests.get(&row.id).is_some_and(|digest| {
                digest.instance.is_some_and(|carried| {
                    carried.exact == self.digest(&payload)
                        && carried.generation >= writer.oldest_generation()
                })
            });
            if carried {
                continue;
            }
            self.write(
                writer,
                row.id,
                InstanceKind::Instance,
                payload,
                limit,
                at_ns,
            )?;
            swept.instance_emitted += 1;
        }
        for row in edges {
            let payload = crate::inventory::instance_semantic_json(row);
            let carried = self.digests.get(&row.instance).is_some_and(|digest| {
                digest.edge.is_some_and(|carried| {
                    carried.exact == self.digest(&payload)
                        && carried.generation >= writer.oldest_generation()
                })
            });
            if carried {
                continue;
            }
            self.write(
                writer,
                row.instance,
                InstanceKind::Edge,
                payload,
                limit,
                at_ns,
            )?;
            swept.edge_emitted += 1;
        }
        Ok(swept)
    }

    /// One contiguous copy of every instance and semantic-edge row, in
    /// presentation order. The final retention dump's instance half;
    /// the caller already proved it fits.
    pub(crate) fn dump_all(
        &mut self,
        writer: &mut EventWriter,
        instances: &[InstanceView],
        edges: &[InstanceSemanticView],
        limit: usize,
        at_ns: u64,
    ) -> Result<(usize, usize), String> {
        let mut emitted = (0, 0);
        for row in instances {
            let payload = crate::inventory::instance_json(row);
            self.write(
                writer,
                row.id,
                InstanceKind::Instance,
                payload,
                limit,
                at_ns,
            )?;
            emitted.0 += 1;
        }
        for row in edges {
            let payload = crate::inventory::instance_semantic_json(row);
            self.write(
                writer,
                row.instance,
                InstanceKind::Edge,
                payload,
                limit,
                at_ns,
            )?;
            emitted.1 += 1;
        }
        Ok(emitted)
    }

    /// Rows whose last record will not be retained once one more line
    /// of `incoming` bytes is appended: `(instances, semantic_edges)`.
    /// A kind never carried counts unretained; a row past the digest
    /// bound (no digest at all) is never counted here — it over-emits
    /// instead — exactly like an over-limit physical edge.
    pub(crate) fn unretained_after(
        &self,
        writer: &EventWriter,
        instances: &[InstanceView],
        edges: &[InstanceSemanticView],
        incoming: u64,
    ) -> (usize, usize) {
        let oldest = writer.oldest_generation_after(incoming);
        let unretained = |id: RegistryInstanceId, kind: InstanceKind| {
            self.digests.get(&id).is_some_and(|digest| {
                let carried = match kind {
                    InstanceKind::Instance => &digest.instance,
                    InstanceKind::Edge => &digest.edge,
                };
                carried.is_none_or(|carried| carried.generation < oldest)
            })
        };
        (
            instances
                .iter()
                .filter(|row| unretained(row.id, InstanceKind::Instance))
                .count(),
            edges
                .iter()
                .filter(|row| unretained(row.instance, InstanceKind::Edge))
                .count(),
        )
    }

    /// One copy of every tracked row's last record, in bytes (the
    /// combined retention dump's size bound).
    pub(crate) fn carried_bytes(&self) -> u64 {
        self.carried_bytes
    }

    /// The largest instance record line written so far.
    pub(crate) fn largest_line(&self) -> u64 {
        self.largest_line
    }
}

/// The most key-operation records one pass writes; the rest wait,
/// counted in `key_operation_events_deferred`.
pub(crate) const KEY_OPERATION_EVENTS_PER_PASS: usize = 4096;

/// What the stream last carried for one projection row: a 128-bit
/// keyed digest of the exact payload plus the generation that
/// carried it (the rotation backstop, like every other emitter)
/// and that record's line bytes (the combined dump's size bound).
#[derive(Debug, Clone, Copy)]
struct KeyOperationDigest {
    exact: (u64, u64),
    generation: u64,
    bytes: u64,
}

/// Per-pass key-operation emission accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KeyOperationEmitted {
    pub emitted: usize,
    pub deferred: usize,
}

/// Bounded changed-row delivery for the H9 projection: `object_observed`
/// and `key_operations_observed` row events, each a cumulative row
/// snapshot at its publication revision. A row emits when its ROW
/// digest changed since the stream last carried it (the revision
/// rides in the event for ordering but never dirties the digest: a
/// revision bump alone re-emits nothing), or when its last record
/// aged out of retention (rotation backstop). Consumers key rows by
/// (bucket, row key) and replace by revision; rows never delete,
/// snapshots are never summed as deltas, and a row's event revision
/// is its last change (the pass marker's `object_revision` names the
/// current revision; unchanged rows persist client-side).
///
/// Memory: one digest per carried row key, bounded by the projection
/// row bounds. Retention-eviction accounting covers the new kinds
/// like the older ones: per-row line bytes bound the combined
/// dump, and `ended` discloses the exact unretained key rows (N11).
#[derive(Debug)]
pub(crate) struct KeyOperationEmitter {
    digests: BTreeMap<String, KeyOperationDigest>,
    per_pass: usize,
    deferred_total: u64,
    carried_bytes: u64,
    largest_line: u64,
    keys: (std::hash::RandomState, std::hash::RandomState),
}

impl Default for KeyOperationEmitter {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyOperationEmitter {
    pub(crate) fn new() -> Self {
        Self::with_cap(KEY_OPERATION_EVENTS_PER_PASS)
    }

    /// An emitter with its own shared per-pass record cap (tests).
    pub(crate) fn with_cap(per_pass: usize) -> Self {
        Self {
            digests: BTreeMap::new(),
            per_pass,
            deferred_total: 0,
            carried_bytes: 0,
            largest_line: 0,
            keys: (std::hash::RandomState::new(), std::hash::RandomState::new()),
        }
    }

    /// Rows holding a digest.
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.tracked_len()
    }

    /// Tracked rows (the combined retention dump's slack bound).
    pub(crate) fn tracked_len(&self) -> usize {
        self.digests.len()
    }

    /// One copy of every tracked row's last record, in bytes (the
    /// combined retention dump's size bound).
    pub(crate) fn carried_bytes(&self) -> u64 {
        self.carried_bytes
    }

    /// The largest key-operation record line written so far.
    pub(crate) fn largest_line(&self) -> u64 {
        self.largest_line
    }

    /// Rows deferred by the per-pass cap so far.
    #[cfg(test)]
    pub(crate) fn deferred_total(&self) -> u64 {
        self.deferred_total
    }

    /// The row digest: hashes the row only, never the revision or
    /// bucket (both are implied by the tracking key and travel in
    /// the event for ordering).
    fn digest(&self, payload: &serde_json::Value) -> (u64, u64) {
        let bytes = payload["row"].to_string();
        (
            self.keys.0.hash_one(bytes.as_bytes()),
            self.keys.1.hash_one(bytes.as_bytes()),
        )
    }

    /// Whether the stream still carries this exact payload: same
    /// digest, and its generation retained on disk.
    fn carried(&self, key: &str, exact: (u64, u64), writer: &EventWriter) -> bool {
        self.digests.get(key).is_some_and(|carried| {
            carried.exact == exact && carried.generation >= writer.oldest_generation()
        })
    }

    /// Write one row record and remember it.
    fn write(
        &mut self,
        writer: &mut EventWriter,
        key: &str,
        kind: &str,
        payload: &serde_json::Value,
        at_ns: u64,
    ) -> Result<(), String> {
        let exact = self.digest(payload);
        let bytes = writer.append_sized(kind, payload.clone(), at_ns)?;
        self.largest_line = self.largest_line.max(bytes);
        self.carried_bytes = self.carried_bytes.saturating_add(bytes);
        if let Some(old) = self.digests.insert(
            key.to_string(),
            KeyOperationDigest {
                exact,
                generation: writer.generation(),
                bytes,
            },
        ) {
            self.carried_bytes = self.carried_bytes.saturating_sub(old.bytes);
        }
        Ok(())
    }

    /// Emit one pass of projection rows from the published
    /// publication (stale-aware): changed-or-unretained rows up to
    /// the per-pass cap, the rest deferred and counted. Tracking is
    /// bounded by the current publication: digests for absent rows
    /// evict after every pass.
    pub(crate) fn emit(
        &mut self,
        writer: &mut EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        at_ns: u64,
    ) -> Result<KeyOperationEmitted, String> {
        let mut emitted = 0usize;
        let mut deferred = 0usize;
        let events = projection_row_events(observations);
        let current: std::collections::BTreeSet<&str> =
            events.iter().map(|(key, _, _)| key.as_str()).collect();
        for (key, kind, payload) in &events {
            let exact = self.digest(payload);
            if self.carried(key, exact, writer) {
                continue;
            }
            if emitted >= self.per_pass {
                deferred = deferred.saturating_add(1);
                continue;
            }
            self.write(writer, key, kind, payload, at_ns)?;
            emitted = emitted.saturating_add(1);
        }
        self.evict_absent(&current);
        self.deferred_total = self.deferred_total.saturating_add(deferred as u64);
        Ok(KeyOperationEmitted { emitted, deferred })
    }

    /// One exact copy of every uncarried projection row, in
    /// publication order. The final retention sweep's key-operation
    /// third; the caller owns the retention reservation. Tracking
    /// stays bounded by the swept publication, like [`Self::emit`].
    pub(crate) fn sweep_exact(
        &mut self,
        writer: &mut EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        at_ns: u64,
    ) -> Result<usize, String> {
        let mut emitted = 0usize;
        let events = projection_row_events(observations);
        let current: std::collections::BTreeSet<&str> =
            events.iter().map(|(key, _, _)| key.as_str()).collect();
        for (key, kind, payload) in &events {
            let exact = self.digest(payload);
            if self.carried(key, exact, writer) {
                continue;
            }
            self.write(writer, key, kind, payload, at_ns)?;
            emitted = emitted.saturating_add(1);
        }
        self.evict_absent(&current);
        Ok(emitted)
    }

    /// One contiguous copy of every projection row, in publication
    /// order. The final retention dump's key-operation third; the
    /// caller already proved it fits.
    pub(crate) fn dump_all(
        &mut self,
        writer: &mut EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        at_ns: u64,
    ) -> Result<usize, String> {
        let mut emitted = 0;
        for (key, kind, payload) in &projection_row_events(observations) {
            self.write(writer, key, kind, payload, at_ns)?;
            emitted += 1;
        }
        Ok(emitted)
    }

    /// Projection rows whose last record will not be retained once
    /// one more line of `incoming` bytes is appended.
    pub(crate) fn unretained_after(
        &self,
        writer: &EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        incoming: u64,
    ) -> usize {
        let oldest = writer.oldest_generation_after(incoming);
        projection_row_keys(observations)
            .iter()
            .filter(|key| {
                self.digests
                    .get(*key)
                    .is_some_and(|digest| digest.generation < oldest)
            })
            .count()
    }

    /// Evict tracking for rows absent from the current publication,
    /// so digest memory stays bounded by live rows (never by churn
    /// history). Safe: absent rows never reappear under the same key
    /// (object ids are never reused; key-operation and unknown rows
    /// are retained, never dropped), so no evicted digest is ever
    /// needed again.
    fn evict_absent(&mut self, current: &std::collections::BTreeSet<&str>) {
        let mut evicted_bytes = 0u64;
        self.digests.retain(|key, digest| {
            if current.contains(key.as_str()) {
                true
            } else {
                evicted_bytes = evicted_bytes.saturating_add(digest.bytes);
                false
            }
        });
        self.carried_bytes = self.carried_bytes.saturating_sub(evicted_bytes);
    }
}

/// One object row's stream key.
fn object_event_key(object: u64) -> String {
    format!("o:{object}")
}

/// One proved-key row's stream key.
fn known_event_key(row: &crate::key_operation_projection::KeyAggRow) -> String {
    format!(
        "k:{}:{}:{}:{}:{}",
        row.instance, row.object, row.category, row.role, row.metadata_at_use
    )
}

/// One unknown-key summary row's stream key.
fn unknown_event_key(row: &crate::key_operation_projection::UnknownAggRow) -> String {
    format!("u:{}:{}", row.category, row.reason)
}

/// Every projection row's stream key, in publication order. The
/// retention backstop iterates keys without building payloads.
fn projection_row_keys(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<String> {
    let mut keys = Vec::new();
    for row in &observations.objects {
        keys.push(object_event_key(row.object));
    }
    for row in &observations.key_operations {
        keys.push(known_event_key(row));
    }
    for row in &observations.unknown_key_operations {
        keys.push(unknown_event_key(row));
    }
    keys
}

/// Every projection row as its stream event: replacement key, kind
/// and cumulative payload. Rows render through the single section
/// renderer, so JSON and JSONL agree by construction. Sessions ride
/// no stream kind (snapshot-only); session lifecycle reaches the
/// stream through `object_observed` rows' session attribution.
fn projection_row_events(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<(String, &'static str, serde_json::Value)> {
    use crate::key_operation_projection::{
        key_row_json, object_row_json, observations_version, unknown_row_json,
    };
    // The row's H9 section version, bound on-stream: consumers
    // dispatch role/creation vocabularies per event and refuse
    // unknown versions (absent means v1 for pre-6.07c streams).
    let version = observations_version(observations);
    let mut events = Vec::new();
    for row in &observations.objects {
        let payload = serde_json::json!({
            "revision": observations.revision,
            "version": version,
            "row": object_row_json(row, version),
        });
        events.push((object_event_key(row.object), "object_observed", payload));
    }
    for row in &observations.key_operations {
        let payload = serde_json::json!({
            "revision": observations.revision,
            "version": version,
            "bucket": "known",
            "row": key_row_json(row),
        });
        events.push((known_event_key(row), "key_operations_observed", payload));
    }
    for row in &observations.unknown_key_operations {
        let payload = serde_json::json!({
            "revision": observations.revision,
            "version": version,
            "bucket": "unknown",
            "row": unknown_row_json(row, version),
        });
        events.push((unknown_event_key(row), "key_operations_observed", payload));
    }
    events
}

/// Whether one contiguous copy of every tracked row of all four
/// kinds (physical edges, instances, key-operation rows), plus a
/// tail of `tail` bytes, is guaranteed to survive retention: the
/// combined dump's fit bound. Rows past the digest bound
/// (unreachable while the registry enforces the same limit) only
/// undercount here; the exact unretained count after the dump is
/// the backstop, so a misjudged dump is disclosed, never silent.
pub(crate) fn combined_dump_fits(
    edges: &EdgeEmitter,
    instances: &InstanceEmitter,
    key_operations: &KeyOperationEmitter,
    writer: &EventWriter,
    tail: u64,
) -> bool {
    let slack = DUMP_LINE_SLACK.saturating_mul(
        edges
            .tracked_len()
            .saturating_add(instances.tracked_len())
            .saturating_add(key_operations.tracked_len()) as u64,
    );
    let dump = edges
        .carried_bytes()
        .saturating_add(instances.carried_bytes())
        .saturating_add(key_operations.carried_bytes())
        .saturating_add(slack)
        .saturating_add(tail);
    dump <= writer.contiguous_capacity(
        edges
            .largest_line()
            .max(instances.largest_line())
            .max(key_operations.largest_line())
            .saturating_add(DUMP_LINE_SLACK),
    )
}

/// The exact `ended` payload and its four unretained counts:
/// physical edges, instances, semantic edges and key-operation rows
/// settle together. `ended(counts)` builds the payload carrying
/// `counts`; the counts are recomputed for that payload's exact
/// line length until stable. Starting from the sweep's `estimate`
/// (taken for the reserved tail, at least as long as any real
/// `ended` line) the counts can only fall, and longer counts never
/// shorten the line, so this converges to counts that are exact
/// for the line actually written.
#[allow(clippy::too_many_arguments)] // The four converging emitters plus writer, presentation, selected key rows, estimate and payload.
pub(crate) fn settle_ended_combined(
    edges: &EdgeEmitter,
    instances: &InstanceEmitter,
    key_operations: &KeyOperationEmitter,
    writer: &EventWriter,
    presentation: &Presentation,
    key_observations: &crate::key_operation_projection::ObjectObservations,
    estimate: (usize, usize, usize, usize),
    at_ns: u64,
    ended: impl Fn((usize, usize, usize, usize)) -> serde_json::Value,
) -> ((usize, usize, usize, usize), serde_json::Value) {
    let mut counts = estimate;
    // The convergence bound counts the SELECTED publication's key
    // rows (N11) — the same rows the sweep settled.
    let key_rows = key_observations.objects.len().saturating_add(
        key_observations
            .key_operations
            .len()
            .saturating_add(key_observations.unknown_key_operations.len()),
    );
    let bound = presentation
        .edges
        .len()
        .saturating_add(presentation.instances.len())
        .saturating_add(presentation.semantic_edges.len())
        .saturating_add(key_rows)
        .saturating_add(1);
    for _ in 0..=bound {
        let payload = writer.project_ended_payload(ended(counts), at_ns);
        let incoming = writer.line_len("ended", &payload, at_ns);
        let exact = (
            edges.unretained_after(writer, &presentation.edges, incoming),
            instances
                .unretained_after(
                    writer,
                    &presentation.instances,
                    &presentation.semantic_edges,
                    incoming,
                )
                .0,
            instances
                .unretained_after(
                    writer,
                    &presentation.instances,
                    &presentation.semantic_edges,
                    incoming,
                )
                .1,
            key_operations.unretained_after(writer, key_observations, incoming),
        );
        if exact == counts {
            return (counts, payload);
        }
        counts = exact;
    }
    unreachable!("the unretained counts converge within rows + 1 steps")
}

/// One gap as a `gap_recorded` payload: the IDENTICAL caller/module/
/// pid/subject/reason/budget shape snapshot gaps carry.
pub(crate) fn gap_payload(index: usize, gap: &GapView) -> serde_json::Value {
    serde_json::json!({
        "index": index,
        "caller": gap.caller.map(|caller| caller.label()),
        "module": gap.module.map(|module| module.label()),
        "pid": gap.pid,
        "subject": gap.subject,
        "reason": gap.reason,
        "budget": gap.budget.map(|refusal| serde_json::json!({
            "resource": refusal.resource,
            "limit": refusal.limit,
            "requested": refusal.requested,
        })).unwrap_or(serde_json::Value::Null),
    })
}

/// A `gap_repeated` payload: gap `index` (its position in `gap_recorded`
/// order, equal to its `gaps[]` index) now stands at `repeats` recordings.
pub(crate) fn gap_repeated_payload(index: usize, repeats: u64) -> serde_json::Value {
    serde_json::json!({"index": index, "repeats": repeats})
}

/// The single place gap events are written. **Every emitter that appends
/// gap events (the per-pass emitter, the stop-time emitter, the final
/// flush before `ended`, the snapshot sync emitter) must call
/// [`GapEmitter::emit`]; never append `gap_recorded` or `gap_repeated`
/// directly**, or the replayed stream diverges from the snapshot.
///
/// `gap_recorded{index, ...identity}` goes out once per distinct gap, in
/// `gaps[]` order. `gap_repeated{index, repeats}` goes out mid-run only
/// when a gap's cumulative count crosses a power of two (live signal,
/// O(gaps * log passes) lines per run, so a steady recurring gap lets the
/// stream go quiet); values seen mid-run are lower bounds. The `flush`
/// call, made once before `ended` on every clean termination, emits the
/// exact count of every gap whose count differs from its last emitted
/// value, so the last value per index equals the snapshot. A stream that
/// was cut short has no `ended`, and its last values are lower bounds.
#[derive(Debug, Default)]
pub(crate) struct GapEmitter {
    /// Per retained gap, the `repeats` the stream last carried.
    emitted: Vec<u64>,
}

impl GapEmitter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Emit new gaps and power-of-two repeat crossings (`flush` false), or
    /// every outstanding exact count (`flush` true). Returns the number
    /// of new `gap_recorded` events.
    pub(crate) fn emit(
        &mut self,
        writer: &mut EventWriter,
        gaps: &[GapView],
        flush: bool,
        at_ns: u64,
    ) -> Result<usize, String> {
        let fresh = gaps.len().saturating_sub(self.emitted.len());
        for (index, gap) in gaps.iter().enumerate().skip(self.emitted.len()) {
            writer.append("gap_recorded", gap_payload(index, gap), at_ns)?;
            self.emitted.push(1);
        }
        for (index, gap) in gaps.iter().enumerate() {
            let last = self.emitted[index];
            let due = if flush {
                gap.repeats != last
            } else {
                gap.repeats > last && gap.repeats.ilog2() > last.ilog2()
            };
            if due {
                writer.append(
                    "gap_repeated",
                    gap_repeated_payload(index, gap.repeats),
                    at_ns,
                )?;
                self.emitted[index] = gap.repeats;
            }
        }
        Ok(fresh)
    }
}

/// One committed pass as a `pass_committed` payload: what the pass
/// scanned, the resulting totals, and this pass's loss accounting —
/// including the additive `pending_aggregates` count of settled
/// losses still awaiting disclosure, so mid-run markers read partial
/// like the text coverage line instead of a clean zero.
pub(crate) fn pass_payload(
    report: &PassReport,
    presentation: &Presentation,
    published: &crate::key_operation_projection::ObjectObservations,
    new_gaps: usize,
    suppressed_delta: u64,
) -> serde_json::Value {
    serde_json::json!({
        "pass": report.pass,
        "scanned": report.scanned,
        "maps_matched": report.maps_matched,
        "native_callers": report.native_callers,
        "scan_callers": report.scan_callers,
        "totals": {
            "callers": presentation.callers.len(),
            "modules": presentation.modules.len(),
            "edges": presentation.edges.len(),
        },
        "new_gaps": new_gaps,
        "suppressed_delta": suppressed_delta,
        "gaps_suppressed": presentation.gaps_suppressed,
        "pending_aggregates": presentation.pending_aggregate_loss,
        "object_revision": published.revision,
        "object_status": published.status.label(),
        "object_version": crate::key_operation_projection::observations_version(published),
    })
}

/// The terminal `ended` payload: final budgets plus stream accounting.
pub(crate) fn ended_payload(
    presentation: &Presentation,
    ended_ns: u64,
    writer: &EventWriter,
) -> serde_json::Value {
    let document = render_json_from_presentation(presentation);
    serde_json::json!({
        "ended_ns": ended_ns,
        "passes": presentation.passes,
        "budgets": document["budgets"].clone(),
        "gaps_suppressed": presentation.gaps_suppressed,
        "caller_metadata": presentation.caller_metadata.summary.json(),
        "stream": {
            "rotations": writer.rotations(),
            "evicted_events": writer.evicted_events(),
            "evicted_bytes": writer.evicted_bytes(),
        },
    })
}

/// Periodic `totals` cadence (`--event-interval`): at most one
/// totals event per pass, phase-locked to actual emissions — a late
/// pass moves the next due date instead of bursting, and the check
/// rides the existing pass ticks, so stop never waits for it.
pub(crate) struct TotalsCadence {
    interval_ns: u64,
    next_due_ns: u64,
}

impl TotalsCadence {
    pub(crate) fn new(interval: Duration, started_ns: u64) -> Self {
        let interval_ns = interval.as_nanos().min(u128::from(u64::MAX)) as u64;
        Self {
            interval_ns,
            next_due_ns: started_ns.saturating_add(interval_ns),
        }
    }

    /// Whether a totals event is due at this pass.
    pub(crate) fn due(&self, now_ns: u64) -> bool {
        now_ns >= self.next_due_ns
    }

    /// Phase the cadence to an emission: the next totals is due one
    /// interval after this pass, never sooner (no catch-up bursts).
    pub(crate) fn mark_emitted(&mut self, now_ns: u64) {
        self.next_due_ns = now_ns.saturating_add(self.interval_ns);
    }
}

/// Emitter queues still waiting after a commit: the totals
/// `deferred` section.
#[derive(Clone, Copy, Default)]
pub(crate) struct DeferredCounts {
    pub edge_events: u64,
    pub instance_events: u64,
    pub semantic_edge_events: u64,
    pub key_operation_events: u64,
}

/// The periodic `totals` payload: the current report-summary counts
/// (callers, modules, edges, entries, key rows, coverage), the
/// emitter deferred queues, and the writer accounting — all values
/// the report already carries, as a mid-run snapshot — plus the
/// additive `pending_aggregates` count of settled losses still
/// awaiting disclosure, matching the text coverage line. `pass` is
/// the trailing pass number (the preceding `pass_committed`'s
/// `pass`); `passes` is the completed-pass count, matching `ended`.
pub(crate) fn totals_payload(
    pass: u64,
    presentation: &Presentation,
    deferred: &DeferredCounts,
    writer: &EventWriter,
) -> serde_json::Value {
    let observations = &presentation.object_observations;
    let (logical, forwarding) = layer_entry_totals(presentation);
    let (stdout_lines, stdout_bytes) = writer.stdout_lost();
    serde_json::json!({
        "pass": pass,
        "passes": presentation.passes,
        "callers": presentation.callers.len(),
        "modules": presentation.modules.len(),
        "edges": presentation.edges.len(),
        "instances": presentation.instances.len(),
        "semantic_edges": presentation.semantic_edges.len(),
        "gaps": presentation.gaps.len(),
        "gaps_suppressed": presentation.gaps_suppressed,
        "pending_aggregates": presentation.pending_aggregate_loss,
        "refusals": presentation.budgets.refusals(),
        "entries": {
            "logical": logical,
            "forwarding": forwarding,
        },
        "key_operations": {
            "revision": observations.revision,
            "status": observations.status.label(),
            "objects": observations.objects.len(),
            "known_rows": observations.key_operations.len(),
            "unknown_rows": observations.unknown_key_operations.len(),
        },
        "deferred": {
            "edge_events": deferred.edge_events,
            "instance_events": deferred.instance_events,
            "semantic_edge_events": deferred.semantic_edge_events,
            "key_operation_events": deferred.key_operation_events,
        },
        "stream": {
            "rotations": writer.rotations(),
            "evicted_events": writer.evicted_events(),
            "evicted_bytes": writer.evicted_bytes(),
        },
        "stdout_lost": {
            "lines": stdout_lines,
            "bytes": stdout_bytes,
        },
    })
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

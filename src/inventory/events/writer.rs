//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/events.rs

use super::*;

impl EventWriter {
    /// Supply a real anonymous disk-file sink for producer controls. This
    /// bypasses no production filesystem gate: those have separate tests.
    /// Rotation is disabled; create/rename/eviction are not qualified here.
    #[cfg(test)]
    pub(crate) fn anonymous_test_sink(file: File) -> Self {
        Self {
            path: PathBuf::from("anonymous-producer-control"),
            sink: EventSink::File(file),
            directory: None,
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
        let (file, directory) = open_event_live_file(path)?;
        let rotation_seq = next_rotation_seq(&directory, path);
        Ok(Self {
            path: path.to_path_buf(),
            sink: EventSink::File(file),
            directory: Some(directory),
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
            directory: None,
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

    /// Whether one contiguous copy of `records` last records, `carried_bytes`
    /// together and none longer than `largest_line`, plus a tail of `tail`
    /// bytes, is guaranteed to survive retention.
    pub(super) fn dump_fits(
        &self,
        records: usize,
        carried_bytes: u64,
        largest_line: u64,
        tail: u64,
    ) -> bool {
        let slack = DUMP_LINE_SLACK.saturating_mul(records as u64);
        let dump = carried_bytes.saturating_add(slack).saturating_add(tail);
        dump <= self.contiguous_capacity(largest_line.saturating_add(DUMP_LINE_SLACK))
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
    pub(super) fn project_ended_payload(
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

    pub(super) fn rotate_if_needed(&mut self, incoming_len: u64) -> Result<(), String> {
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

    pub(super) fn rotate(&mut self) -> Result<(), String> {
        let EventSink::File(file) = &mut self.sink else {
            return Err("internal error: rotation on a stdout event stream".into());
        };
        file.flush()
            .map_err(|error| format!("flushing event stream before rotation failed: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("syncing event stream before rotation failed: {error}"))?;
        let identity = {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = file
                .metadata()
                .map_err(|error| format!("reading event stream before rotation failed: {error}"))?;
            (metadata.dev(), metadata.ino())
        };
        let seq = self.rotation_seq;
        self.rotation_seq = self.rotation_seq.saturating_add(1);
        let rotated_name = rotated_path(&self.path, seq);
        let Some(directory) = &self.directory else {
            return Err("internal error: rotation without a held directory".into());
        };
        check_live_name(directory, &self.path, identity)?;
        rename_live_to_rotated(directory, &self.path, &rotated_name)?;
        self.retained.push_back(RetainedFile {
            seq,
            events: self.events_in_file,
            bytes: self.current_bytes,
            covered_events: self.live_covered_events,
            covered_bytes: self.live_covered_bytes,
            identity,
        });
        self.live_covered_events = 0;
        self.live_covered_bytes = 0;
        self.rotations = self.rotations.saturating_add(1);
        *file = reopen_event_live_file(directory, &self.path).map_err(|error| {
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
    pub(super) fn enforce_retention(&mut self) -> Result<(), String> {
        while self.retained.len() + 1 > self.max_files {
            let Some(oldest) = self.retained.pop_front() else {
                break;
            };
            let victim = rotated_path(&self.path, oldest.seq);
            let Some(directory) = &self.directory else {
                return Err("internal error: retention without a held directory".into());
            };
            let eviction = remove_retained_file(directory, &victim, oldest.identity)?;
            let reason = match eviction {
                Eviction::Done => format!(
                    "retention keeps at most {} files; the oldest rotation was deleted and its events (plus the earlier evictions its records covered) are accounted here, not silently lost",
                    self.max_files,
                ),
                Eviction::LeftAnotherFile => {
                    "the name holds another file; it was left in place".to_string()
                }
            };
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
                "reason": reason,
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


/// Stall bound for the draining-reader tests. The writer must block
/// until the reader drains, so `stall_ms` measures scheduling
/// jitter, not loss: exact-0 fails under load (28 ms max across the
/// feature-combo matrix, 2 ms in a full default run, 1 flake in 55
/// isolated runs). 100 ms is ~3.5x the max observed yet 50x under
/// the tests' own 5 s reader timeout.
const DRAINING_READER_MAX_STALL_MS: u64 = 100;

/// Lossless delivery to a draining reader: every byte arrives, no
/// timeout, no drop, and the poll wait stays within scheduling
/// jitter (see [`DRAINING_READER_MAX_STALL_MS`]).
fn assert_lossless_drain(drops: SinkDrops) {
    assert_eq!(drops.timeouts, 0, "draining reader timed out: {drops:?}");
    assert_eq!(drops.dropped_bytes, 0, "draining reader dropped: {drops:?}");
    assert!(
        drops.stall_ms <= DRAINING_READER_MAX_STALL_MS,
        "draining stall {} ms exceeds {DRAINING_READER_MAX_STALL_MS} ms: {drops:?}",
        drops.stall_ms
    );
}

#[test]
fn lossless_drain_bound_bites_one_past_the_pinned_ceiling() {
    // Pins the ceiling: a bump needs a new measurement note on the const.
    assert_eq!(DRAINING_READER_MAX_STALL_MS, 100);
    let over = SinkDrops {
        timeouts: 0,
        dropped_bytes: 0,
        stall_ms: 101,
        cancelled_sheds: 0,
    };
    // Expected-panic noise: the hook is process-global, so no swap.
    let caught = std::panic::catch_unwind(|| assert_lossless_drain(over));
    assert!(caught.is_err(), "a 101 ms stall must fail the drain bound");
    assert_lossless_drain(SinkDrops {
        timeouts: 0,
        dropped_bytes: 0,
        stall_ms: 100,
        cancelled_sheds: 0,
    });
}

#[test]
fn diagnostic_line_reaches_a_ready_reader_without_waiting() {
    let (writer, mut reader) = pair();
    reader
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let drops = try_diagnostic_line_on_fd(writer.as_raw_fd(), "diagnostic").unwrap();
    let mut received = [0; 11];
    reader.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"diagnostic\n");
    assert_eq!(drops, SinkDrops::default());
}

#[test]
fn diagnostic_line_sheds_a_stalled_sink_without_changing_shared_flags() {
    let (writer, _reader) = pair();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    while filler.write(&[7; 65536]).is_ok() {}
    filler.set_nonblocking(false).unwrap();
    let started = Instant::now();
    let drops = try_diagnostic_line_on_fd(writer.as_raw_fd(), "diagnostic").unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(drops.dropped_bytes, 11);
    assert_eq!(drops.timeouts, 1);
    // SAFETY: querying flags on our still-owned socket.
    assert_eq!(
        unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK,
        0
    );
}

#[test]
fn diagnostic_line_returns_closed_sink_errors_without_panicking() {
    let (writer, reader) = pair();
    drop(reader);
    assert!(try_diagnostic_line_on_fd(writer.as_raw_fd(), "diagnostic").is_err());
}

fn pair() -> (UnixStream, UnixStream) {
    UnixStream::pair().unwrap()
}

#[test]
fn flush_delivers_bytes_to_a_live_reader() {
    let (writer, mut reader) = pair();
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_millis(250));

    sink.write_all(b"LOST 3 events\n").unwrap();
    sink.flush().unwrap();

    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut got = vec![0u8; b"LOST 3 events\n".len()];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(got, b"LOST 3 events\n");
    assert_eq!(sink.take_drops(), SinkDrops::default());
}

#[test]
fn stalled_flush_drops_with_counters_past_its_budget() {
    let (writer, reader) = pair();
    // No reader drains: fill the socket buffer, then the bounded flush
    // must time out instead of blocking forever.
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::ZERO);

    sink.write_all(b"stalled frame\n").unwrap();
    sink.flush().unwrap();

    let drops = sink.take_drops();
    assert_eq!(drops.timeouts, 1);
    assert_eq!(drops.dropped_bytes, b"stalled frame\n".len() as u64);
    assert_eq!(sink.take_drops(), SinkDrops::default());
    drop(reader);
}

#[test]
fn writes_past_the_cap_flush_through_a_live_reader() {
    let (writer, mut reader) = pair();
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_secs(30));

    let chunk = vec![9u8; SINK_BUFFER_BYTES * 3];
    let expected_len = chunk.len();
    // A live reader drains concurrently: a bounded writer cannot promise
    // that the socket buffers an entire multi-batch frame before reading.
    let reader_thread = std::thread::spawn(move || {
        reader
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got = vec![0u8; expected_len];
        reader.read_exact(&mut got).unwrap();
        got
    });
    sink.write_all(&chunk).unwrap();
    sink.flush().unwrap();
    let got = reader_thread.join().unwrap();
    assert_eq!(got, chunk);
    assert_lossless_drain(sink.take_drops());
}

#[test]
fn partial_space_does_not_block_past_the_budget() {
    use std::os::fd::{AsRawFd, FromRawFd};
    // A pipe, like the slow-pipe sink: POLLOUT fires on ANY free
    // space (unix sockets wait for a substantially drained buffer,
    // which would only re-test the timeout path). Fill it, free a
    // single trickle, then flush a full buffer against a reader
    // that only trickles: every freed byte re-arms poll and a
    // blocking write trickles the whole buffer. The bounded flush
    // must time out and drop instead (E-slow-sink: trickle-flushes
    // stalled 28.7s past the budget and bled 13707 ring records).
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `pipe` succeeded, so both fds are open and owned here.
    let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    // SAFETY: same pipe; the write end is open and owned here.
    let mut writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    set_blocking(writer.as_raw_fd(), false);
    let chunk = vec![7u8; 65536];
    while writer.write(&chunk).is_ok() {}
    set_blocking(writer.as_raw_fd(), true);
    // Free a whole page: pipes gate POLLOUT on page slots, not
    // bytes, so poll fires and a blocking write proceeds into the
    // trickle instead of timing out up front.
    let mut trickle = vec![0u8; 4096];
    reader.read_exact(&mut trickle).unwrap();
    // A continuously trickling reader, like the 4 KB/s slow-pipe:
    // every freed byte re-arms poll, so a bound-defying flush
    // trickles the whole buffer instead of timing out.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_reader = stop.clone();
    let reader_thread = std::thread::spawn(move || {
        use std::os::fd::AsRawFd as _;
        set_blocking(reader.as_raw_fd(), false);
        let mut buf = vec![0u8; 100];
        while !stop_reader.load(std::sync::atomic::Ordering::Relaxed) {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    });

    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_millis(20));
    sink.write_all(&vec![8u8; SINK_BUFFER_BYTES]).unwrap();
    let start = Instant::now();
    sink.flush().unwrap();
    let elapsed = start.elapsed();
    let drops = sink.take_drops();
    drop(sink);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    reader_thread.join().unwrap();

    assert_eq!(
        drops.timeouts, 1,
        "flush waited out the stall instead of dropping"
    );
    assert!(drops.dropped_bytes > 0, "stall dropped no bytes");
    assert!(
        elapsed < Duration::from_millis(150),
        "flush blocked {elapsed:?} past its 20ms budget"
    );
}

#[cfg(test)]
fn set_blocking(fd: std::os::fd::RawFd, blocking: bool) {
    // SAFETY: fd is an open pipe end owned by the test.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0);
    let flags = if blocking {
        flags & !libc::O_NONBLOCK
    } else {
        flags | libc::O_NONBLOCK
    };
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFL, flags) }, 0);
}

/// F-11: the owned child inherits fd 1's open file description, so a
/// sink that flips O_NONBLOCK on the shared description flips the
/// child's writes to EAGAIN under backpressure — and a second `dup`
/// cannot provide isolation, because `dup` aliases the description.
/// The sink must leave the shared description's status flags alone.
fn description_flags(fd: std::os::fd::RawFd) -> libc::c_int {
    // SAFETY: the test owns every fd it reads here.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0, "fcntl F_GETFL failed");
    flags
}

fn pipe_files() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd as _;
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `pipe` succeeded, so both fds are open and owned here.
    unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    }
}

#[test]
fn stdout_sink_from_a_pipe_leaves_the_shared_description_blocking() {
    let (mut reader, writer) = pipe_files();
    // The sibling shares the description the way an owned child's
    // inherited fd 1 does.
    let sibling = writer.try_clone().unwrap();
    let mut sink = stdout_sink_from(writer.as_raw_fd()).unwrap();
    assert_eq!(
        description_flags(sibling.as_raw_fd()) & libc::O_NONBLOCK,
        0,
        "the sink changed the shared description's status flags"
    );
    // The sink itself still delivers through the poll bound.
    sink.begin_tick(Duration::from_millis(250));
    sink.write_all(b"pipe bytes\n").unwrap();
    sink.flush().unwrap();
    let mut got = vec![0u8; b"pipe bytes\n".len()];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(got, b"pipe bytes\n");
    assert_eq!(sink.take_drops(), SinkDrops::default());
}

#[test]
fn stdout_sink_from_a_socket_leaves_the_shared_description_blocking() {
    let (writer, mut reader) = pair();
    let sibling = writer.try_clone().unwrap();
    let mut sink = stdout_sink_from(writer.as_raw_fd()).unwrap();
    assert_eq!(
        description_flags(sibling.as_raw_fd()) & libc::O_NONBLOCK,
        0,
        "the sink changed the shared description's status flags"
    );
    sink.begin_tick(Duration::from_millis(250));
    sink.write_all(b"socket bytes\n").unwrap();
    sink.flush().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut got = vec![0u8; b"socket bytes\n".len()];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(got, b"socket bytes\n");
    assert_eq!(sink.take_drops(), SinkDrops::default());
}

#[test]
fn stdout_sink_from_a_file_leaves_the_shared_description_alone() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let sibling = file.as_file().try_clone().unwrap();
    let before = description_flags(sibling.as_raw_fd());
    let mut sink = stdout_sink_from(file.as_raw_fd()).unwrap();
    assert_eq!(
        description_flags(sibling.as_raw_fd()),
        before,
        "the sink changed the shared description's status flags"
    );
    sink.begin_tick(Duration::from_millis(250));
    sink.write_all(b"file bytes\n").unwrap();
    sink.flush().unwrap();
    assert_eq!(sink.take_drops(), SinkDrops::default());
    let landed = std::fs::read(file.path()).unwrap();
    assert_eq!(landed, b"file bytes\n");
}

#[test]
fn stdout_sink_is_unbuffered_by_construction() {
    // The poll bound can only meter bytes it can see: a buffered
    // inner (StdoutLock's LineWriter) parks bytes past the poll
    // loop, and its EAGAIN escapes as a hard error that kills the
    // observer (E-slow-sink rerun: "flushing stdout: Resource
    // temporarily unavailable"). Production's constructor returns
    // the raw-fd enum, unbuffered; this pins the type at compile time.
    fn assert_raw_inner(_: &SinkWriter<StdoutInner>) {}
    let mut sink = stdout_sink().unwrap();
    assert_raw_inner(&sink);
    assert_eq!(sink.take_drops(), SinkDrops::default());
}

#[test]
fn the_reopened_pipe_sink_binds_its_own_private_description() {
    // The other half of the F-11 contract: the sink's own pipe fd
    // carries O_NONBLOCK (the poll bound binds), while the shared
    // description it was reopened from stays blocking.
    let (_reader, writer) = pipe_files();
    let sibling = writer.try_clone().unwrap();
    let sink = stdout_sink_from(writer.as_raw_fd()).unwrap();
    assert_ne!(
        description_flags(sink.inner.as_raw_fd()) & libc::O_NONBLOCK,
        0,
        "the sink's private description must be nonblocking"
    );
    assert_eq!(
        description_flags(sibling.as_raw_fd()) & libc::O_NONBLOCK,
        0,
        "the shared description must stay blocking"
    );
}

#[test]
fn the_socket_sink_uses_per_call_flags_not_fd_flags() {
    // Documents the socket design: neither the sink's dup nor the
    // shared description carries O_NONBLOCK, because every write is
    // a MSG_DONTWAIT send.
    let (writer, _reader) = pair();
    let sibling = writer.try_clone().unwrap();
    let sink = stdout_sink_from(writer.as_raw_fd()).unwrap();
    assert!(matches!(sink.inner, StdoutInner::Socket(_)));
    assert_eq!(
        description_flags(sink.inner.as_raw_fd()) & libc::O_NONBLOCK,
        0
    );
    assert_eq!(description_flags(sibling.as_raw_fd()) & libc::O_NONBLOCK, 0);
}

#[test]
fn a_dead_socket_peer_is_an_error_not_a_drop() {
    // The socket path keeps broken-pipe semantics: MSG_NOSIGNAL
    // turns the dead peer into EPIPE, which propagates instead of
    // counting as a drop.
    let (writer, reader) = pair();
    drop(reader);
    let mut sink = stdout_sink_from(writer.as_raw_fd()).unwrap();
    sink.begin_tick(Duration::from_millis(250));
    sink.write_all(b"no one listens\n").unwrap();
    let error = sink.flush().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(sink.take_drops(), SinkDrops::default());
}

/// Fills the socket buffer behind `writer`'s back, so the sink's
/// flush finds no room and must wait out its budget (or abort on
/// cancellation). Returns the payload the test offered the sink.
fn stalled_sink_with(
    budget: Duration,
    stop: Option<crate::run::StopToken>,
) -> (SinkWriter<UnixStream>, UnixStream, Vec<u8>) {
    let (writer, reader) = pair();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    drop(filler);
    let mut sink = SinkWriter::new(writer).unwrap();
    if let Some(stop) = stop {
        sink.watch_stop(stop);
    }
    sink.begin_tick(budget);
    let payload = vec![8u8; 4096];
    sink.write_all(&payload).unwrap();
    (sink, reader, payload)
}

#[test]
fn stalled_flush_without_cancel_waits_out_its_budget() {
    // Control for the cancel test below: unwatched, the same stalled
    // flush rides out the whole budget before dropping. (Sliced
    // polls draw from the same budget, so the drop policy is
    // unchanged.)
    let (mut sink, _reader, payload) = stalled_sink_with(Duration::from_millis(250), None);
    let start = Instant::now();
    sink.flush().unwrap();
    let elapsed = start.elapsed();
    let drops = sink.take_drops();
    assert!(
        elapsed >= Duration::from_millis(200),
        "fixture did not stall: flush returned in {elapsed:?}"
    );
    assert_eq!(drops.timeouts, 1);
    assert_eq!(drops.dropped_bytes, payload.len() as u64);
    assert_eq!(
        drops.cancelled_sheds, 0,
        "the budget path sheds without the cancel record"
    );
}

#[test]
fn cancel_flag_aborts_a_stalled_flush_promptly_with_counters() {
    // F4: SIGINT during a slow-sink flush held 232ms past the signal
    // (one 250ms poll retried past the interruption). With the flag
    // watched, the flush sheds on the interruption, or at worst at
    // the next slice end.
    let (token, stop) = crate::run::mint_observable_test_stop();
    let (mut sink, _reader, payload) =
        stalled_sink_with(Duration::from_millis(250), Some(token));
    let setter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        let set = Instant::now();
        stop.observe_sigint();
        set
    });
    sink.flush().unwrap();
    let returned = Instant::now();
    let set = setter.join().unwrap();
    // Saturating: if the setter thread itself stalls past the flush,
    // the bound holds trivially instead of flaking.
    let after_set = returned.saturating_duration_since(set);
    assert!(
        after_set < Duration::from_millis(150),
        "cancel abort took {after_set:?} after the flag (budget 250ms)"
    );
    let drops = sink.take_drops();
    assert_eq!(drops.timeouts, 1);
    assert_eq!(drops.dropped_bytes, payload.len() as u64);
}

#[test]
fn cancel_with_room_available_delivers_instead_of_dropping() {
    // The prompt shed is not a blind drop: bytes the reader already
    // has room for still leave, so a fast-sink cancel stays lossless.
    let (writer, mut reader) = pair();
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.watch_stop(crate::run::mint_test_stop_token(true));
    sink.begin_tick(Duration::from_millis(250));
    sink.write_all(b"late trace bytes\n").unwrap();
    sink.flush().unwrap();
    assert_eq!(sink.take_drops(), SinkDrops::default());
    reader
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut got = vec![0u8; b"late trace bytes\n".len()];
    reader.read_exact(&mut got).unwrap();
    assert_eq!(got, b"late trace bytes\n");
}

#[test]
fn broken_pipe_is_an_error_not_a_drop() {
    let (writer, reader) = pair();
    drop(reader);
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_millis(250));

    sink.write_all(b"no one listens\n").unwrap();
    let error = sink.flush().unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(sink.take_drops(), SinkDrops::default());
}

/// The watched constructors wire the exact token they are given,
/// minted by a real stop state: the sink is built first and the
/// stop observed after, so a construct-time snapshot would fail —
/// only live sharing passes. An unwired sink never observes.
#[test]
fn watched_stdout_sink_observes_the_passed_stop_flag() {
    let quiet = watched_stdout_sink(crate::run::mint_test_stop_token(false)).unwrap();
    assert!(!quiet.cancelled(), "an unset flag cancels nothing");
    let (token, stop) = crate::run::mint_observable_test_stop();
    let sink = watched_stdout_sink(token).unwrap();
    assert!(!sink.cancelled(), "no stop observed yet");
    stop.observe_sigint();
    assert!(
        sink.cancelled(),
        "a watched sink must see the stop observed after construction"
    );
    let unwired = stdout_sink().unwrap();
    assert!(
        !unwired.cancelled(),
        "the unwired primitive stays unwired no matter the flag"
    );
}

/// Same contract for the degraded null sink.
#[test]
fn watched_null_sink_observes_the_passed_stop_flag() {
    let quiet = watched_null_sink(crate::run::mint_test_stop_token(false)).unwrap();
    assert!(!quiet.cancelled(), "an unset flag cancels nothing");
    let (token, stop) = crate::run::mint_observable_test_stop();
    let sink = watched_null_sink(token).unwrap();
    assert!(!sink.cancelled(), "no stop observed yet");
    stop.observe_sigint();
    assert!(
        sink.cancelled(),
        "a watched sink must see the stop observed after construction"
    );
}

/// Deterministic cancel record at the sink level: a pre-observed
/// token over a stalled transport sheds on the cancel path (not
/// the budget path), recording the typed `cancelled_sheds`.
#[test]
fn pre_observed_stop_sheds_a_stalled_flush_on_the_cancel_path() {
    let (mut sink, _reader, payload) = stalled_sink_with(
        Duration::from_millis(250),
        Some(crate::run::mint_test_stop_token(true)),
    );
    sink.flush().unwrap();
    let drops = sink.take_drops();
    assert_eq!(drops.timeouts, 1);
    assert_eq!(drops.dropped_bytes, payload.len() as u64);
    assert_eq!(
        drops.cancelled_sheds, 1,
        "a stopped flush must take the cancel path, not the budget path"
    );
}

/// PA-14: a single write larger than the ceiling must not grow the
/// buffer past `SINK_BUFFER_BYTES`. Bounded partial writes accept only
/// the free prefix; the remainder follows via `write_all` with byte
/// order preserved to a ready reader.
#[test]
fn single_write_larger_than_ceiling_is_partial_and_bounded() {
    let (writer, reader) = pair();
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_secs(30));
    let len = SINK_BUFFER_BYTES + 32768;
    let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();

    let accepted = sink.write(&payload).unwrap();
    assert_eq!(
        accepted, SINK_BUFFER_BYTES,
        "oversize write must fill only the ceiling"
    );
    assert!(accepted < payload.len());
    assert!(
        sink.buf.len() <= SINK_BUFFER_BYTES,
        "buffer grew past ceiling: {}",
        sink.buf.len()
    );

    let reader_thread = std::thread::spawn(move || {
        let mut reader = reader;
        reader
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut got = vec![0u8; len];
        reader.read_exact(&mut got).unwrap();
        got
    });
    sink.write_all(&payload[accepted..]).unwrap();
    sink.flush().unwrap();
    let got = reader_thread.join().unwrap();
    assert_eq!(got, payload);
    assert_lossless_drain(sink.take_drops());
}

/// PA-14 healthy twin: the same large frame via `write_all` reaches a
/// ready reader whole, in order, without drops.
#[test]
fn write_all_twin_delivers_same_large_frame_losslessly() {
    let (writer, reader) = pair();
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_secs(30));
    let len = SINK_BUFFER_BYTES + 32768;
    let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();

    let reader_thread = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut reader = reader;
        reader.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut got = vec![0u8; len];
        reader.read_exact(&mut got)?;
        Ok(got)
    });
    sink.write_all(&payload).unwrap();
    sink.flush().unwrap();
    let got = reader_thread.join().unwrap().unwrap();
    assert_eq!(got, payload);
    assert_lossless_drain(sink.take_drops());
}

/// PA-14: when the buffer is partly full, `write` reports only the
/// free space instead of growing past the ceiling.
#[test]
fn write_reports_free_space_when_buffer_partly_full() {
    let (writer, _reader) = pair();
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_secs(30));

    let prefix = vec![1u8; 1000];
    assert_eq!(sink.write(&prefix).unwrap(), 1000);

    let payload = vec![2u8; SINK_BUFFER_BYTES];
    let accepted = sink.write(&payload).unwrap();
    assert_eq!(accepted, SINK_BUFFER_BYTES - 1000);
    assert_eq!(sink.buf.len(), SINK_BUFFER_BYTES);
}

/// PA-14: a multi-chunk `write_all` stays bounded before the final
/// flush and still delivers every byte in order to a draining reader.
#[test]
fn large_multi_chunk_write_all_stays_bounded_and_ordered() {
    let (writer, reader) = pair();
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_secs(30));
    let len = SINK_BUFFER_BYTES * 3 + 12345;
    let payload: Vec<u8> = (0..len).map(|i| ((i * 31) % 256) as u8).collect();

    let reader_thread = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut reader = reader;
        reader.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut got = vec![0u8; len];
        reader.read_exact(&mut got)?;
        Ok(got)
    });
    sink.write_all(&payload).unwrap();
    assert!(
        sink.buf.len() <= SINK_BUFFER_BYTES,
        "buffered {} past ceiling after write_all",
        sink.buf.len()
    );
    sink.flush().unwrap();
    let got = reader_thread.join().unwrap().unwrap();
    assert_eq!(got, payload);
    assert_lossless_drain(sink.take_drops());
}

/// PA-14: a stalled large offer sheds with a finite buffer: every
/// offered byte is counted as dropped, none is held past the flush.
#[test]
fn stalled_large_write_sheds_with_finite_buffer() {
    let (writer, _reader) = pair();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    drop(filler);

    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::ZERO);
    let len = SINK_BUFFER_BYTES * 2 + 1000;
    let payload = vec![8u8; len];

    let start = Instant::now();
    sink.write_all(&payload).unwrap();
    assert!(
        sink.buf.len() <= SINK_BUFFER_BYTES,
        "stalled write buffered {} past ceiling",
        sink.buf.len()
    );
    sink.flush().unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(1),
        "stalled large write blocked {elapsed:?}"
    );
    let drops = sink.take_drops();
    assert_eq!(drops.dropped_bytes, len as u64);
    assert!(drops.timeouts >= 1);
    assert!(sink.buf.is_empty());
}

/// PA-14: a cancelled large offer sheds promptly with a finite buffer.
#[test]
fn cancelled_large_write_sheds_promptly_with_finite_buffer() {
    let (writer, _reader) = pair();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    drop(filler);

    let mut sink = SinkWriter::new(writer).unwrap();
    sink.watch_stop(crate::run::mint_test_stop_token(true));
    sink.begin_tick(Duration::from_millis(250));
    let len = SINK_BUFFER_BYTES * 2 + 1000;
    let payload = vec![8u8; len];

    let start = Instant::now();
    sink.write_all(&payload).unwrap();
    assert!(
        sink.buf.len() <= SINK_BUFFER_BYTES,
        "cancelled write buffered {} past ceiling",
        sink.buf.len()
    );
    sink.flush().unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(150),
        "cancelled large write took {elapsed:?}"
    );
    let drops = sink.take_drops();
    assert_eq!(drops.dropped_bytes, len as u64);
    assert!(drops.timeouts >= 1);
    assert!(sink.buf.is_empty());
}

/// PA-14: a large offer to a dead peer is a transport error, not a
/// drop, and the retained buffer stays within the ceiling.
#[test]
fn large_write_to_dead_peer_is_error_not_drop_with_bounded_buffer() {
    let (writer, reader) = pair();
    drop(reader);
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_millis(250));
    let len = SINK_BUFFER_BYTES + 1000;
    let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();

    let accepted = sink.write(&payload).unwrap();
    assert_eq!(accepted, SINK_BUFFER_BYTES);
    assert_eq!(sink.buf.len(), SINK_BUFFER_BYTES);

    let error = sink.write(&payload[accepted..]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(sink.take_drops(), SinkDrops::default());
    assert!(sink.buf.len() <= SINK_BUFFER_BYTES);

    let (writer, reader) = pair();
    drop(reader);
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.begin_tick(Duration::from_millis(250));
    let error = sink.write_all(&payload).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(sink.take_drops(), SinkDrops::default());
    assert!(sink.buf.len() <= SINK_BUFFER_BYTES);
}

/// The startup stdio preserve: after
/// [`preserve_stdio_private_descriptions`], a transport for fd 1
/// must come from the preserved clone, never from a reopen — a
/// shed reopen of an invoker-owned pipe fails EACCES. The preserve
/// runs in a child (a fresh `OnceLock`, piped stdout), with a
/// reopen that always fails the way the shed one does.
const PRESERVED_LINE: &[u8] = b"PRESERVED STDOUT\n";

fn scoped_test(test: &str) -> String {
    let module = module_path!().split_once("::").unwrap().1;
    format!("{module}::{test}")
}

fn preserve_child(test: &str) {
    let Some(mode) = crate::test_support::isolation::child_key(&scoped_test(test)) else {
        return;
    };
    // The parent pipes our stdout: fd 1 must be the FIFO case.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(1, &raw mut stat) }, 0);
    assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFIFO);
    let eacces = || io::Error::from_raw_os_error(libc::EACCES);
    match mode.as_str() {
        "preserve" => {
            preserve_stdio_private_descriptions();
            let mut transport = test_transport_with_reopen(1, |_| Err(eacces()))
                .expect("preserved stdout must bypass the reopen");
            transport.write_all(PRESERVED_LINE).unwrap();
            transport.flush().unwrap();
        }
        "no-preserve" => match test_transport_with_reopen(1, |_| Err(eacces())) {
            Ok(_) => panic!("unpreserved stdout must use the reopen"),
            Err(error) => assert_eq!(error.raw_os_error(), Some(libc::EACCES)),
        },
        "retarget" => {
            preserve_stdio_private_descriptions();
            // A fresh pipe takes over fd 1, the way the dashboard's
            // capture pipe takes over fd 2: the fd still names a
            // FIFO, but a different file than the saved one.
            let mut ends = [0; 2];
            assert_eq!(
                unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
                0,
                "pipe2 failed: {}",
                io::Error::last_os_error()
            );
            // SAFETY: both ends are fresh descriptors owned here.
            let (read, write) = unsafe {
                (
                    std::fs::File::from_raw_fd(ends[0]),
                    std::fs::File::from_raw_fd(ends[1]),
                )
            };
            // SAFETY: `dup2` of our own pipe end onto fd 1.
            assert_eq!(unsafe { libc::dup2(write.as_raw_fd(), 1) }, 1);
            drop(write);
            let mut transport = stdout_transport_on_fd(1).expect("retargeted stdout must open");
            transport.write_all(PRESERVED_LINE).unwrap();
            transport.flush().unwrap();
            drop(transport);
            // fd 1 still holds the new pipe's write end, so the read
            // end never sees EOF: poll it nonblocking instead.
            // SAFETY: flag change on our own pipe end.
            let flags = unsafe { libc::fcntl(read.as_raw_fd(), libc::F_GETFL) };
            assert!(
                unsafe {
                    libc::fcntl(read.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                } >= 0,
                "O_NONBLOCK failed: {}",
                io::Error::last_os_error()
            );
            let mut got = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut read = read;
            loop {
                match read.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => got.extend_from_slice(&chunk[..read]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("new pipe read failed: {error}"),
                }
            }
            assert!(
                got.windows(PRESERVED_LINE.len())
                    .any(|bytes| bytes == PRESERVED_LINE),
                "the transport must write the retargeted fd 1, not the saved \
                     description: new pipe held {got:?}",
            );
        }
        other => panic!("unknown preserve child mode {other:?}"),
    }
    std::process::exit(0);
}

fn preserve_command(test: &str, mode: &str) -> std::process::Command {
    let mut command = crate::test_support::isolation::command(&scoped_test(test), mode);
    command.stdout(std::process::Stdio::piped());
    command
}

#[test]
fn preserved_stdout_bypasses_a_failing_reopen() {
    preserve_child("preserved_stdout_bypasses_a_failing_reopen");
    let output = preserve_command("preserved_stdout_bypasses_a_failing_reopen", "preserve")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        output
            .stdout
            .windows(PRESERVED_LINE.len())
            .any(|bytes| bytes == PRESERVED_LINE),
        "preserved stdout never delivered the line: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

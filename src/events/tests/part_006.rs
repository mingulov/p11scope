/// A ring as the kernel lays it out: a header before every record, places of
/// eight bytes, and positions that only grow and start again at zero.
struct RawRing {
    data: Vec<u8>,
    consumer: std::rc::Rc<std::cell::Cell<usize>>,
    producer: usize,
    discarded: u64,
}

const BEGUN: u32 = 1 << 31;
const DISCARDED: u32 = 1 << 30;

/// Gives the place free when it is dropped, as the real reader's record does.
struct RawItem {
    bytes: Vec<u8>,
    consumer: std::rc::Rc<std::cell::Cell<usize>>,
    end: usize,
}

impl Deref for RawItem {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for RawItem {
    fn drop(&mut self) {
        self.consumer.set(self.end);
    }
}

impl RawRing {
    fn starting_at(position: usize) -> Self {
        Self {
            data: vec![0; 64],
            consumer: std::rc::Rc::new(std::cell::Cell::new(position)),
            producer: position,
            discarded: 0,
        }
    }

    fn write(&mut self, at: usize, bytes: &[u8]) {
        for (i, byte) in bytes.iter().enumerate() {
            let place = at.wrapping_add(i) % self.data.len();
            self.data[place] = *byte;
        }
    }

    fn read(&self, at: usize, len: usize) -> Vec<u8> {
        let place = |i| at.wrapping_add(i) % self.data.len();
        (0..len).map(|i| self.data[place(i)]).collect()
    }

    /// Reserve a record and write it in the state `flags`; its position.
    fn put(&mut self, bytes: &[u8], flags: u32) -> usize {
        let at = self.producer;
        let end = at.wrapping_add((8 + bytes.len()).next_multiple_of(8));
        assert!(end.wrapping_sub(self.consumer.get()) <= self.data.len());
        self.write(at, &(bytes.len() as u32 | flags).to_ne_bytes());
        self.write(at.wrapping_add(8), bytes);
        self.producer = end;
        at
    }

    fn finish(&mut self, at: usize) {
        let header = u32::from_ne_bytes(self.read(at, 4).try_into().unwrap());
        self.write(at, &(header & !BEGUN).to_ne_bytes());
    }

    fn head(&mut self, stop: Option<usize>) -> BoundedRecord<RawItem> {
        loop {
            let at = self.consumer.get();
            if stop == Some(at) {
                return BoundedRecord::Reached;
            }
            let header = u32::from_ne_bytes(self.read(at, 4).try_into().unwrap());
            if at == self.producer || header & BEGUN != 0 {
                return BoundedRecord::Pending;
            }
            let len = (header & !DISCARDED) as usize;
            let end = at.wrapping_add((8 + len).next_multiple_of(8));
            if header & DISCARDED == 0 {
                return BoundedRecord::Item(RawItem {
                    bytes: self.read(at.wrapping_add(8), len),
                    consumer: self.consumer.clone(),
                    end,
                });
            }
            self.consumer.set(end);
            self.discarded += 1;
        }
    }
}

impl RecordSource for RawRing {
    fn next_record(&mut self) -> Option<impl Deref<Target = [u8]> + '_> {
        match self.head(None) {
            BoundedRecord::Item(item) => Some(item),
            _ => None,
        }
    }
    fn discarded(&self) -> u64 {
        self.discarded
    }
}

impl BoundedRecordSource for RawRing {
    fn positions(&self) -> aya::maps::ring_buf::RingBufPositions {
        aya::maps::ring_buf::RingBufPositions {
            consumer: self.consumer.get(),
            producer: self.producer,
            capacity: self.data.len(),
        }
    }
    fn consumer(&self) -> usize {
        self.consumer.get()
    }
    fn bounded_record(
        &mut self,
        stop: usize,
    ) -> Result<BoundedRecord<impl Deref<Target = [u8]> + '_>> {
        let consumer = self.consumer.get();
        let (capacity, distance) = (self.data.len(), stop.wrapping_sub(consumer));
        if distance > capacity {
            return Err(
                aya::maps::ring_buf::RingBufBoundaryError::BoundaryOutOfRange {
                    consumer,
                    stop,
                    capacity,
                    distance,
                }
                .into(),
            );
        }
        Ok(self.head(Some(stop)))
    }
}

/// One reading by the loop with a stop, or by the one without: the first byte
/// of every record the step got, and how it ended.
fn read_raw(
    ring: &mut RawRing,
    stop: Option<usize>,
    quantum: Option<usize>,
) -> (Vec<u8>, Result<(bool, bool)>) {
    let mut seen = Vec::new();
    let consumer = ring.consumer.clone();
    let mut last = None;
    let step = |bytes: &[u8]| {
        assert_ne!(last, Some(consumer.get()), "the record before is let go");
        last = Some(consumer.get());
        seen.push(bytes.first().copied().unwrap_or(0));
        ControlFlow::Continue(())
    };
    let ended = match stop {
        Some(stop) => read_records_to(ring, stop, quantum, None, step),
        None => {
            let polled = read_records(ring, quantum, step);
            Ok((false, polled.backlog))
        }
    };
    (seen, ended)
}

/// The cases of both loops, over positions that start again at zero within the
/// buffer and over ordinary ones.
#[test]
fn both_loops_take_the_same_records_from_a_ring() {
    for start in [0, 40, usize::MAX - 23] {
        for bounded in [false, true] {
            let case = format!("start={start} bounded={bounded}");
            let ring = |records: &[(&[u8], u32)]| {
                let mut ring = RawRing::starting_at(start);
                for (bytes, flags) in records {
                    ring.put(bytes, *flags);
                }
                let stop = bounded.then_some(ring.producer);
                (ring, stop)
            };

            // Any length goes to the step, the empty one too.
            let (mut lengths, stop) = ring(&[(&[1; 3], 0), (&[], 0), (&[3; 16], 0)]);
            let (seen, ended) = read_raw(&mut lengths, stop, None);
            assert_eq!((seen, ended.unwrap()), (vec![1, 0, 3], (false, false)));
            assert_eq!(lengths.consumer(), lengths.producer, "{case}");

            // The limit is reached with nothing waiting: only the next reading
            // can tell. With one more waiting it is still there.
            for (records, left) in [(2u8, vec![]), (3, vec![3])] {
                let bytes: Vec<_> = (1..=records).map(|n| [n; 8]).collect();
                let records: Vec<_> = bytes.iter().map(|b| (&b[..], 0)).collect();
                let (mut full, stop) = ring(&records);
                let (seen, ended) = read_raw(&mut full, stop, Some(0));
                assert_eq!((seen, ended.unwrap()), (vec![], (false, true)), "{case}");
                let (seen, ended) = read_raw(&mut full, stop, Some(2));
                assert_eq!((seen, ended.unwrap()), (vec![1, 2], (false, true)));
                let (seen, ended) = read_raw(&mut full, stop, Some(2));
                assert_eq!((seen, ended.unwrap()), (left, (false, false)), "{case}");
            }

            // Discarded records are passed without the step, are counted by
            // the ring and do not use up the limit, also at the very end.
            let (mut thrown, stop) = ring(&[
                (&[1; 8], DISCARDED),
                (&[2; 8], 0),
                (&[3; 8], DISCARDED),
            ]);
            let (seen, ended) = read_raw(&mut thrown, stop, Some(2));
            assert_eq!((seen, ended.unwrap()), (vec![2], (false, false)), "{case}");
            assert_eq!(thrown.discarded(), 2, "{case}");
            assert_eq!(thrown.consumer(), thrown.producer, "{case}");
        }
    }
}

#[test]
fn an_unfinished_record_ends_both_loops_and_hides_what_is_behind() {
    for start in [0, usize::MAX - 23] {
        for bounded in [false, true] {
            let mut ring = RawRing::starting_at(start);
            ring.put(&[1; 8], 0);
            let begun = ring.put(&[2; 8], BEGUN);
            ring.put(&[3; 8], 0);
            let stop = bounded.then_some(ring.producer);
            let (seen, ended) = read_raw(&mut ring, stop, None);
            assert_eq!(seen, [1], "bounded={bounded}");
            assert_eq!(ring.consumer(), begun, "bounded={bounded}");
            if bounded {
                let error = ended.unwrap_err().to_string();
                assert!(error.contains("(32 bytes unread)"), "{error}");
            } else {
                assert_eq!(ended.unwrap(), (false, false), "reads as an empty ring");
            }
            ring.finish(begun);
            let (seen, ended) = read_raw(&mut ring, stop, None);
            assert_eq!((seen, ended.unwrap()), (vec![2, 3], (false, false)));
        }
    }
}

#[test]
fn the_loop_with_a_stop_leaves_what_came_later() {
    let mut ring = RawRing::starting_at(usize::MAX - 15);
    ring.put(&[1; 8], 0);
    let stop = ring.producer;
    // Nothing behind the stop is looked at, finished or not.
    ring.put(&[2; 8], BEGUN);
    let (seen, ended) = read_raw(&mut ring, Some(stop), None);
    assert_eq!((seen, ended.unwrap()), (vec![1], (true, false)));
    assert_eq!(ring.consumer(), stop);
    // A reader that is already past the stop says so.
    ring.finish(stop);
    assert_eq!(read_raw(&mut ring, None, None).0, [2]);
    let (seen, ended) = read_raw(&mut ring, Some(stop), None);
    assert_eq!((seen, ended.unwrap()), (vec![], (true, false)));
}

/// Every way to read hands its limit, its stop and the answer of its caller to
/// the loop.
#[test]
fn every_reader_keeps_its_limits() {
    let rows = p11scope_ebpf_common::object_wire::publish_object_descriptors();
    let routes = [
        "poll", "poll_records", "poll_object_records", "poll_dispatched_records",
        "poll_events_to_position", "poll_records_to_position",
        "poll_object_records_to_position", "poll_dispatched_records_to_position",
        "poll_discovery_to_position",
    ];
    // quantum, stop, break at the first record; taken, backlog, record past the stop
    let cases = [
        (Some(2), 24, false, 2, true, false),
        (Some(8), 8, false, 1, false, true),
        (Some(8), 24, true, 1, true, false),
        (Some(8), 24, false, 3, false, false),
        (None, 24, false, 3, false, false),
    ];
    for (route, name) in routes.into_iter().enumerate() {
        for (quantum, stop, breaks, taken, backlog, later) in cases {
            if route < 4 && stop == 8 {
                continue; // no stop
            }
            let case = format!("{name} quantum={quantum:?} stop={stop} breaks={breaks}");
            let mut seen = 0;
            let mut count = || {
                seen += 1;
                if breaks {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            };
            let no_journal = |_| -> ControlFlow<()> { panic!("no journal record") };
            if name == "poll_discovery_to_position" {
                let script = ScriptedRecords::records([(); 3].map(|()| vec![7; 3]), taken);
                let mut drain = DiscoveryDrain::over(script);
                let read = poll_discovery_to_position(&mut drain, stop, quantum, |_| count());
                assert_eq!(read.unwrap(), (later, backlog), "{case}");
                assert_eq!((seen, drain.consumed()), (taken, taken as u64), "{case}");
                continue;
            }
            let script = ScriptedRecords::records([1, 2, 3].map(consumed_event), taken);
            let mut drain = EventDrain::over(script);
            let drain = &mut drain;
            let read = match route {
                0 => Ok((false, drain.poll(quantum, |_| count()))),
                1 => Ok((false, drain.poll_records(quantum, |_| count()))),
                2 => Ok((false, drain.poll_object_records(quantum, &rows, |_| count()))),
                3 => Ok((
                    false,
                    drain.poll_dispatched_records(quantum, &rows, |_| count(), no_journal),
                )),
                4 => poll_events_to_position(drain, stop, quantum, |_| count()),
                5 => poll_records_to_position(drain, stop, quantum, |_| count()),
                6 => poll_object_records_to_position(drain, stop, quantum, &rows, |_| count()),
                _ => poll_dispatched_records_to_position(
                    drain,
                    stop,
                    quantum,
                    &rows,
                    |_| count(),
                    no_journal,
                ),
            };
            assert_eq!(read.unwrap(), (later, backlog), "{case}");
            assert_eq!((seen, drain.consumed()), (taken, taken as u64), "{case}");
            assert_eq!(drain.calls_taken().get(), taken as u64, "{case}");
        }
    }
}

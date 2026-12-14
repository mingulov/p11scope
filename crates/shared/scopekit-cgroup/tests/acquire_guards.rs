//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Acquire-engine guard tests: the `SampleScratch` zeroing drop (M15)
//! and the post-open liveness gate (M35). Both are deterministic: the
//! scratch test inspects freed probe bytes through a recording
//! allocator, the gate test sequences liveness across gate order.

use scopekit_cgroup::acquire::{
    MEMBERSHIP_PROBE_BYTES, MembershipSource, SampleRefusal, acquire_endpoint_sample,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::io::Read;
use std::rc::Rc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Bytes observed at each probe-sized deallocation, in free order. The
/// probe size is unique to the two `SampleScratch` buffers, so every
/// entry is one scratch buffer's last bytes — whatever test freed it.
static PROBE_DEALLOCS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

struct RecordingAlloc;

unsafe impl GlobalAlloc for RecordingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == MEMBERSHIP_PROBE_BYTES {
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()).to_vec() };
            // Bounded handoff: the recorder lock is held only across a
            // push, so a cross-thread recording in flight clears
            // quickly; same-thread re-entry (never a probe buffer —
            // only the recorder's own small Vec buffer reallocates
            // under the push) is dropped after the bound, never
            // deadlocked.
            for _ in 0..1000 {
                if let Ok(mut recorded) = PROBE_DEALLOCS.try_lock() {
                    recorded.push(bytes);
                    break;
                }
                std::thread::yield_now();
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: RecordingAlloc = RecordingAlloc;

#[derive(Default)]
struct Counts {
    checks: usize,
    opens: usize,
    reads: usize,
}

struct CountingHandle {
    body: Vec<u8>,
    cursor: usize,
    counts: Rc<RefCell<Counts>>,
}

impl Read for CountingHandle {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.counts.borrow_mut().reads += 1;
        let count = (self.body.len() - self.cursor).min(out.len());
        out[..count].copy_from_slice(&self.body[self.cursor..self.cursor + count]);
        self.cursor += count;
        Ok(count)
    }
}

/// Liveness sequenced across gate order: the first `ok_checks` checks
/// answer alive, then the original is gone. Opens and reads counted.
struct SequencedSource {
    ok_checks: usize,
    body: Vec<u8>,
    counts: Rc<RefCell<Counts>>,
}

impl MembershipSource for SequencedSource {
    type Handle = CountingHandle;

    fn is_cancelled(&self) -> bool {
        false
    }

    fn deadline(&self) -> Instant {
        // Far enough to never fire under scheduling jitter.
        Instant::now() + Duration::from_secs(30)
    }

    fn check_original(&mut self) -> Result<(), SampleRefusal> {
        let mut counts = self.counts.borrow_mut();
        counts.checks += 1;
        if counts.checks <= self.ok_checks {
            Ok(())
        } else {
            Err(SampleRefusal::OriginalExited)
        }
    }

    fn open_membership(&mut self) -> Result<Self::Handle, SampleRefusal> {
        self.counts.borrow_mut().opens += 1;
        Ok(CountingHandle {
            body: self.body.clone(),
            cursor: 0,
            counts: self.counts.clone(),
        })
    }
}

fn sequenced(ok_checks: usize) -> (SequencedSource, Rc<RefCell<Counts>>) {
    let counts = Rc::new(RefCell::new(Counts::default()));
    let source = SequencedSource {
        ok_checks,
        body: b"0::/init.scope\n".to_vec(),
        counts: counts.clone(),
    };
    (source, counts)
}

#[test]
fn post_open_gate_is_observable_through_read_count() {
    // The second gate consumes the second successful check, so the
    // pre-read gate fails before the first read: opens=1, reads=0.
    // Kills M35 (deleted post-open gate): the mutant reaches the same
    // refusal only after one read. Read count is pinned behavior, not
    // an incidental detail — every acquire corpus vector pins it.
    let (mut source, counts) = sequenced(2);
    let refusal = acquire_endpoint_sample(&mut source);
    assert_eq!(refusal, Err(SampleRefusal::OriginalExited));
    let counts = counts.borrow();
    assert_eq!(counts.opens, 1, "one open before the refusal");
    assert_eq!(
        counts.reads, 0,
        "the post-open gate must precede the first read"
    );
}

#[test]
fn sample_scratch_is_zero_before_deallocation() {
    // Privacy is behavior: both probe buffers hold membership bytes
    // during the sample and must read back all-zero at free time.
    // Kills M15 (dropped zeroing): the freed bytes still hold the
    // membership text. Other tests in this binary free their own
    // scratch too, so the count is a lower bound but every entry —
    // whoever freed it — must be zero.
    let before = PROBE_DEALLOCS.lock().expect("recorder").len();
    let (mut source, _) = sequenced(usize::MAX);
    acquire_endpoint_sample(&mut source).expect("healthy sample");
    let recorded = PROBE_DEALLOCS.lock().expect("recorder");
    let fresh = &recorded[before..];
    assert!(
        fresh.len() >= 2,
        "one sample frees exactly two probe buffers, saw {}",
        fresh.len()
    );
    for (index, bytes) in fresh.iter().enumerate() {
        assert_eq!(bytes.len(), MEMBERSHIP_PROBE_BYTES);
        assert!(
            bytes.iter().all(|byte| *byte == 0),
            "raw bytes survived drop in probe buffer {index}"
        );
    }
}

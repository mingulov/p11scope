
/// Keymeta Task 7 `INFO_KIND` publication (spec §17.4, fix9 R1): the
/// endpoint→kind cell is written once with the kind in the low byte
/// and read back; re-publication, a nonzero cell, kind zero and a
/// readback mismatch all refuse. Follows the `ENDPOINT_OBJECT`
/// precedent; the map is never frozen.
#[test]
fn info_kind_publication_writes_once_and_reads_back() {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_PROVIDER;
    struct Cells {
        cells: BTreeMap<u32, u64>,
        corrupt_readback: bool,
    }
    impl super::InfoKindIo for Cells {
        fn read_kind(&mut self, endpoint: u32) -> Result<u64> {
            let value = self.cells.get(&endpoint).copied().unwrap_or(0);
            Ok(if self.corrupt_readback {
                value ^ 0xFF
            } else {
                value
            })
        }
        fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()> {
            self.cells.insert(endpoint, value);
            Ok(())
        }
    }
    let mut io = Cells {
        cells: BTreeMap::new(),
        corrupt_readback: false,
    };
    super::publish_info_kind_with(&mut io, 7, INFO_KIND_PROVIDER).unwrap();
    assert_eq!(io.cells.get(&7), Some(&1));
    assert!(super::publish_info_kind_with(&mut io, 7, INFO_KIND_PROVIDER).is_err());
    assert!(super::publish_info_kind_with(&mut io, 9, 0).is_err());
    io.cells.insert(11, 2);
    assert!(super::publish_info_kind_with(&mut io, 11, INFO_KIND_PROVIDER).is_err());
    io.corrupt_readback = true;
    assert!(super::publish_info_kind_with(&mut io, 13, INFO_KIND_PROVIDER).is_err());
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): the
/// deadline gates every map operation, not just the cell
/// transaction — when the initial lookup itself reaches the
/// deadline, the zero-write must not start, and the next extend
/// resumes at the write without redoing the read.
#[test]
fn revoke_step_yields_when_the_initial_lookup_reaches_the_deadline() {
    use std::time::{Duration, Instant};
    struct Cells {
        cells: BTreeMap<u32, u64>,
        clock: Rc<Cell<Instant>>,
        past: Instant,
        reads: usize,
        writes: usize,
    }
    impl super::InfoKindIo for Cells {
        fn read_kind(&mut self, endpoint: u32) -> Result<u64> {
            self.reads += 1;
            // The lookup itself consumes the window: the clock reads
            // past the deadline from here on.
            self.clock.set(self.past);
            Ok(self.cells.get(&endpoint).copied().unwrap_or(0))
        }
        fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()> {
            self.writes += 1;
            self.cells.insert(endpoint, value);
            Ok(())
        }
    }
    let start = Instant::now();
    let deadline = start + Duration::from_secs(30);
    let past = deadline + Duration::from_secs(1);
    let clock = Rc::new(Cell::new(start));
    let mut io = Cells {
        cells: BTreeMap::from([(7u32, 1u64)]),
        clock: Rc::clone(&clock),
        past,
        reads: 0,
        writes: 0,
    };
    let mut now = || clock.get();
    let outcome = super::revoke_info_kind_step(
        &mut io,
        7,
        super::RevokeSubstep::ReadInitial,
        deadline,
        &mut now,
    )
    .unwrap();
    assert_eq!(
        outcome,
        super::RevokeStepOutcome::Yielded {
            next: super::RevokeSubstep::WriteZero
        },
        "the crossed deadline yields at the pending write"
    );
    assert_eq!(io.reads, 1, "the initial lookup ran");
    assert_eq!(io.writes, 0, "no zero-write starts past the deadline");
    assert_eq!(io.cells.get(&7), Some(&1), "the cell keeps its kind");
    // The next extend resumes at the write: one write plus its
    // read-back, and no second initial read.
    clock.set(start);
    let (reads_before, writes_before) = (io.reads, io.writes);
    let outcome = super::revoke_info_kind_step(
        &mut io,
        7,
        super::RevokeSubstep::WriteZero,
        deadline,
        &mut now,
    )
    .unwrap();
    assert_eq!(outcome, super::RevokeStepOutcome::Done);
    assert_eq!(
        io.reads - reads_before,
        1,
        "the resume reads back once and redoes no finished read"
    );
    assert_eq!(
        io.writes - writes_before,
        1,
        "the resume writes the cell once"
    );
    assert_eq!(io.cells.get(&7), Some(&0), "the cell clears");
}

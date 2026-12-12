//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Capture facade contracts. Only kernel link/map IO is replaced: the
//! attach set, its retained pins, and the entry validators are production.

use super::super::activation::InventoryAttachRequest;
use super::super::callers::{BatchToken, BatchUnsupported, CallerBatchStep, CallerUseIo};
use super::*;
use crate::discovery::inventory_attach_set::tests as fx;
use crate::fixture_guard::DieWithParent as _;
use crate::plan::AdmissionPolicy;
use p11scope_ebpf_common::inventory_callers::CALLER_ENTRY_COUNT_SATURATED;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn budget(n: u64) -> InventoryBudget {
    InventoryBudget::new(n, n * 8).unwrap()
}

/// A book at instant 100 whose PID scope (if any) has no start time.
fn test_book(n: u64, pair_limit: usize, scope_pid: Option<u32>) -> CaptureBook {
    CaptureBook::new(
        budget(n),
        pair_limit,
        scope_pid.map(|pid| ScopeIncarnation {
            pid,
            start_time: None,
        }),
        100,
    )
}

fn regression(book: &mut CaptureBook, health: &CaptureHealth) -> Option<String> {
    assess_health(book, health).regression
}

/// An attach set that absorbed one module per `(name, endpoints)`, each
/// in its own provider file, plus the deltas each absorb produced.
struct SetFixture {
    dir: tempfile::TempDir,
    set: InventoryAttachSet,
    paths: Vec<PathBuf>,
}

impl SetFixture {
    fn new(n: u64) -> Self {
        // The info twins absorb info-named endpoints through this
        // set: opt into info capture like --provider-info does.
        let mut set = InventoryAttachSet::new(budget(n));
        set.set_info_capture(true);
        Self {
            dir: tempfile::tempdir().unwrap(),
            set,
            paths: Vec::new(),
        }
    }

    /// One pass that adds provider `name` with `endpoints` offsets (and
    /// re-presents every earlier provider, as a real pass would).
    fn pass(&mut self, name: &str, endpoints: u64) -> TargetDelta {
        let path = fx::provider(&self.dir, name, &format!("provider-{name}"));
        self.paths.push(path);
        let files: Vec<(&std::path::Path, String)> = self
            .paths
            .iter()
            .map(|path| (path.as_path(), format!("sha-{}", path.display())))
            .collect();
        let borrowed: Vec<(&std::path::Path, &str)> = files
            .iter()
            .map(|(path, sha)| (*path, sha.as_str()))
            .collect();
        let pins = fx::pass_pins(&borrowed);
        let modules: Vec<_> = self
            .paths
            .iter()
            .map(|path| fx::module(&pins, path, &fx::offsets(endpoints)))
            .collect();
        let plan = fx::lower_named(
            &modules,
            &pins,
            AdmissionPolicy::Inventory(self.set.budget()),
        );
        self.set.absorb(&plan, &pins).delta
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Publish(u32, u32),
    Attach(u32),
    /// One uprobe-multi link over these endpoint IDs (Multi).
    Group(&'static str, Vec<u32>),
    /// One info return link over this endpoint (Singles).
    Return(u32),
    /// One info kind publication (endpoint, kind).
    PublishInfoKind(u32, u8),
    /// One info kind revocation attempt (endpoint).
    RevokeInfoKind(u32),
    /// One INFO_KIND cell read inside a revocation attempt.
    ReadInfoKindCell(u32),
    /// One INFO_KIND cell write inside a revocation attempt.
    WriteInfoKindCell(u32, u64),
}

#[derive(Default)]
struct Log {
    ops: Vec<Op>,
    live: usize,
    /// The entry program each endpoint ID attached (Singles).
    programs: BTreeMap<u32, &'static str>,
}

struct FakeLink {
    log: Arc<Mutex<Log>>,
}

impl Drop for FakeLink {
    fn drop(&mut self) {
        self.log.lock().unwrap().live -= 1;
    }
}

#[derive(Default)]
struct FakeIo {
    log: Arc<Mutex<Log>>,
    /// attach() fails with no link for these endpoint IDs.
    refuse: BTreeSet<u32>,
    /// attach() hands back a link whose custody check then fails.
    poison: BTreeSet<u32>,
    /// attach() fails with EMFILE (no link) for these endpoint IDs.
    emfile: BTreeSet<u32>,
    /// Info return attaches fail with EMFILE (no link) for these
    /// endpoint IDs; entries are unaffected.
    emfile_returns: BTreeSet<u32>,
    /// Info return attaches fail deterministically (no link, no
    /// EMFILE) for these endpoint IDs; entries are unaffected.
    refuse_returns: BTreeSet<u32>,
    /// Info kind revocations fail for these endpoint IDs (the cell
    /// keeps its kind and the write retries on the next extend).
    fail_revokes: BTreeSet<u32>,
    /// Info kind revocation reads sleep past a tight window for
    /// these endpoint IDs (the lookup crosses the extend deadline).
    slow_revoke_reads: BTreeSet<u32>,
    /// The scripted INFO_KIND cells publications write and
    /// revocations clear (absent reads zero, like the map).
    revoke_cells: BTreeMap<u32, u64>,
    /// attach_entry_group() halts as an unsupported kernel would.
    unsupported: bool,
    /// Leaf links an EMFILE halt creates (as a bisect would, after a
    /// poison split) before halting; the halt closes them.
    leaves_before_halt: usize,
    /// attach_entry_group() takes this long (a slow registration walk).
    group_delay: Duration,
    /// ... plus this long per site (per `slow` site when that is set).
    site_delay: Duration,
    /// Only these endpoint IDs cost `site_delay` (empty: every site).
    slow: BTreeSet<u32>,
}

fn entry_id(cookie: u64) -> u32 {
    cookie as u32
}

impl InventoryLinkIo for FakeIo {
    type Link = (FakeLink, u32);

    fn publish_endpoint(&mut self, endpoint: u32, object: PinnedObjectId) -> Result<()> {
        self.log
            .lock()
            .unwrap()
            .ops
            .push(Op::Publish(endpoint, object.0));
        Ok(())
    }

    fn attach(&mut self, request: InventoryAttachRequest<'_>) -> Result<Self::Link> {
        let (id, program, is_return) = match request {
            InventoryAttachRequest::Entry {
                cookie, program, ..
            } => (entry_id(cookie), Some(program), false),
            InventoryAttachRequest::Return { cookie, .. } => (entry_id(cookie), None, true),
            InventoryAttachRequest::Lifecycle { .. } => (u32::MAX, None, false),
        };
        if self.refuse.contains(&id) {
            bail!("kernel refused entry {id}");
        }
        if self.emfile.contains(&id) {
            return Err(
                anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EMFILE))
                    .context(format!("perf_event_open for entry {id}")),
            );
        }
        if is_return && self.emfile_returns.contains(&id) {
            return Err(
                anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EMFILE))
                    .context(format!("perf_event_open for return {id}")),
            );
        }
        if is_return && self.refuse_returns.contains(&id) {
            bail!("kernel refused return {id}");
        }
        let mut log = self.log.lock().unwrap();
        if is_return {
            log.ops.push(Op::Return(id));
        } else {
            log.ops.push(Op::Attach(id));
        }
        if let Some(program) = program {
            log.programs.insert(id, program);
        }
        log.live += 1;
        Ok((
            FakeLink {
                log: self.log.clone(),
            },
            id,
        ))
    }

    fn publish_info_kind(&mut self, endpoint: u32, kind: u8) -> Result<()> {
        self.log
            .lock()
            .unwrap()
            .ops
            .push(Op::PublishInfoKind(endpoint, kind));
        self.revoke_cells.insert(endpoint, u64::from(kind));
        Ok(())
    }

    fn revoke_info_kind(
        &mut self,
        endpoint: u32,
        resume: super::super::RevokeSubstep,
        deadline: Instant,
        now: &mut dyn FnMut() -> Instant,
    ) -> Result<super::super::RevokeStepOutcome> {
        self.log
            .lock()
            .unwrap()
            .ops
            .push(Op::RevokeInfoKind(endpoint));
        struct Cells<'a> {
            cells: &'a mut BTreeMap<u32, u64>,
            log: std::sync::Arc<std::sync::Mutex<Log>>,
            fail: &'a BTreeSet<u32>,
            slow: &'a BTreeSet<u32>,
        }
        impl super::super::InfoKindIo for Cells<'_> {
            fn read_kind(&mut self, endpoint: u32) -> Result<u64> {
                self.log
                    .lock()
                    .unwrap()
                    .ops
                    .push(Op::ReadInfoKindCell(endpoint));
                if self.slow.contains(&endpoint) {
                    std::thread::sleep(Duration::from_millis(200));
                }
                if self.fail.contains(&endpoint) {
                    bail!("injected info kind revoke fault on {endpoint}");
                }
                Ok(self.cells.get(&endpoint).copied().unwrap_or(0))
            }
            fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()> {
                self.log
                    .lock()
                    .unwrap()
                    .ops
                    .push(Op::WriteInfoKindCell(endpoint, value));
                if self.fail.contains(&endpoint) {
                    bail!("injected info kind revoke fault on {endpoint}");
                }
                self.cells.insert(endpoint, value);
                Ok(())
            }
        }
        let mut cells = Cells {
            cells: &mut self.revoke_cells,
            log: std::sync::Arc::clone(&self.log),
            fail: &self.fail_revokes,
            slow: &self.slow_revoke_reads,
        };
        super::super::revoke_info_kind_step(&mut cells, endpoint, resume, deadline, now)
    }

    fn detach(&mut self, _link: &mut Self::Link) -> Result<()> {
        Ok(())
    }

    fn attachment_error(&self, link: &Self::Link) -> Option<String> {
        self.poison
            .contains(&link.1)
            .then(|| format!("post-acquisition failure on {}", link.1))
    }

    /// One link per group, the kernel's bisect modelled exactly: refused
    /// sites fail alone and the accepted ones share one link; EMFILE or an
    /// unsupported kernel halt with no link. The link carries the group's
    /// first accepted ID (so `poison` can target a group).
    fn attach_entry_group(
        &mut self,
        request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<
        super::super::activation::InventoryGroupAttach<Self::Link>,
        p11scope_bpf_multi::BisectHalt,
    > {
        let ids: Vec<u32> = request
            .sites
            .iter()
            .map(|(_, cookie)| entry_id(*cookie))
            .collect();
        let costly = ids
            .iter()
            .filter(|id| self.slow.is_empty() || self.slow.contains(id))
            .count();
        std::thread::sleep(self.group_delay + self.site_delay * costly as u32);
        // Leaves linked before a halt live briefly, then close.
        let halt_leaves = |io: &Self| {
            let leaves: Vec<FakeLink> = (0..io.leaves_before_halt)
                .map(|_| {
                    let mut log = io.log.lock().unwrap();
                    log.ops.push(Op::Group(request.program, ids.clone()));
                    log.live += 1;
                    FakeLink {
                        log: io.log.clone(),
                    }
                })
                .collect();
            leaves.len()
        };
        if self.unsupported {
            let closed_leaves = halt_leaves(self);
            return Err(p11scope_bpf_multi::BisectHalt {
                halt: p11scope_bpf_multi::GroupHalt::Unsupported(
                    std::io::Error::from_raw_os_error(libc::EOPNOTSUPP),
                ),
                closed_leaves,
            });
        }
        if ids.iter().any(|id| self.emfile.contains(id)) {
            let closed_leaves = halt_leaves(self);
            return Err(p11scope_bpf_multi::BisectHalt {
                halt: p11scope_bpf_multi::GroupHalt::Exhausted(std::io::Error::from_raw_os_error(
                    libc::EMFILE,
                )),
                closed_leaves,
            });
        }
        let refused: Vec<(usize, std::io::Error)> = ids
            .iter()
            .enumerate()
            .filter(|(_, id)| self.refuse.contains(id))
            .map(|(index, _)| (index, std::io::Error::from_raw_os_error(libc::EINVAL)))
            .collect();
        let accepted: Vec<u32> = ids
            .iter()
            .copied()
            .filter(|id| !self.refuse.contains(id))
            .collect();
        let mut links = Vec::new();
        if let Some(first) = accepted.first().copied() {
            let mut log = self.log.lock().unwrap();
            log.ops.push(Op::Group(request.program, accepted));
            log.live += 1;
            links.push((
                FakeLink {
                    log: self.log.clone(),
                },
                first,
            ));
        }
        Ok(super::super::activation::InventoryGroupAttach { links, refused })
    }

    /// Info return groups mirror entry groups; EMFILE is driven by
    /// `emfile_returns`, and deterministic per-site refusals by
    /// `refuse` or `refuse_returns`, so entries and returns fail
    /// independently.
    fn attach_return_group(
        &mut self,
        request: InventoryGroupRequest<'_>,
    ) -> std::result::Result<
        super::super::activation::InventoryGroupAttach<Self::Link>,
        p11scope_bpf_multi::BisectHalt,
    > {
        let ids: Vec<u32> = request
            .sites
            .iter()
            .map(|(_, cookie)| entry_id(*cookie))
            .collect();
        if self.unsupported {
            return Err(p11scope_bpf_multi::BisectHalt {
                halt: p11scope_bpf_multi::GroupHalt::Unsupported(
                    std::io::Error::from_raw_os_error(libc::EOPNOTSUPP),
                ),
                closed_leaves: 0,
            });
        }
        if ids.iter().any(|id| self.emfile_returns.contains(id)) {
            return Err(p11scope_bpf_multi::BisectHalt {
                halt: p11scope_bpf_multi::GroupHalt::Exhausted(std::io::Error::from_raw_os_error(
                    libc::EMFILE,
                )),
                closed_leaves: 0,
            });
        }
        let refused_site = |id: &u32| self.refuse.contains(id) || self.refuse_returns.contains(id);
        let refused: Vec<(usize, std::io::Error)> = ids
            .iter()
            .enumerate()
            .filter(|(_, id)| refused_site(id))
            .map(|(index, _)| (index, std::io::Error::from_raw_os_error(libc::EINVAL)))
            .collect();
        let accepted: Vec<u32> = ids.iter().copied().filter(|id| !refused_site(id)).collect();
        let mut links = Vec::new();
        if let Some(first) = accepted.first().copied() {
            let mut log = self.log.lock().unwrap();
            log.ops.push(Op::Group(request.program, accepted));
            log.live += 1;
            links.push((
                FakeLink {
                    log: self.log.clone(),
                },
                first,
            ));
        }
        Ok(super::super::activation::InventoryGroupAttach { links, refused })
    }
}

struct Harness {
    io: FakeIo,
    targets: InventoryTargets,
    links: Vec<InventoryLinked<(FakeLink, u32)>>,
    book: CaptureBook,
    clock: u64,
}

impl Harness {
    fn new(n: u64, scope_pid: Option<u32>) -> Self {
        Self {
            io: FakeIo::default(),
            targets: InventoryTargets::for_capture(budget(n)),
            links: Vec::new(),
            book: test_book(n, 16, scope_pid),
            clock: 1_000,
        }
    }

    /// A Multi capture's harness: entries attach as groups.
    fn multi(n: u64, scope_pid: Option<u32>) -> Self {
        let mut harness = Self::new(n, scope_pid);
        harness.book.backend = AttachBackend::Multi;
        harness
    }

    /// The groups the IO created, in order: (program, member IDs).
    fn group_ops(&self) -> Vec<(&'static str, Vec<u32>)> {
        self.ops()
            .into_iter()
            .filter_map(|op| match op {
                Op::Group(program, ids) => Some((program, ids)),
                _ => None,
            })
            .collect()
    }

    /// The capture-wide group invariants: every endpoint is a member of at
    /// most one group, every member is attached, every group's links are
    /// still in custody under that group's identity, and no Singles link
    /// exists beside groups.
    fn assert_group_invariants(&self) {
        let mut seen = BTreeSet::new();
        for group in &self.book.groups {
            for member in &group.members {
                assert!(
                    seen.insert(member.0),
                    "endpoint {} is a member of two groups: {:?}",
                    member.0,
                    self.book.groups
                );
            }
            let held = self
                .links
                .iter()
                .filter(|link| {
                    link.target
                        == super::super::activation::InventoryLinkIdentity::EntryGroup(group.serial)
                })
                .count();
            assert_eq!(held, group.links, "group {} link custody", group.serial);
        }
        assert!(
            self.links.iter().all(|link| !matches!(
                link.target,
                super::super::activation::InventoryLinkIdentity::Entry(_)
            )),
            "a Singles link beside groups"
        );
        assert!(
            self.book.attached.iter().all(|id| seen.contains(id)),
            "an attached endpoint outside every group"
        );
    }

    fn extend_with_custody(
        &mut self,
        delta: TargetDelta,
        source: &dyn CaptureTargets,
        window: ExtendWindow,
        custody: &mut dyn FnMut() -> std::result::Result<(), String>,
    ) -> ExtendReceipt {
        let mut receipt = ExtendReceipt::default();
        let clock = &mut self.clock;
        let mut now = || {
            *clock += 10;
            *clock
        };
        extend_entries_with(
            &mut self.io,
            &mut self.targets,
            &mut self.links,
            &mut self.book,
            delta,
            source,
            window,
            custody,
            &mut now,
            &mut receipt,
        );
        receipt
    }

    fn extend(&mut self, delta: TargetDelta, source: &dyn CaptureTargets) -> ExtendReceipt {
        self.extend_with_custody(delta, source, wide(), &mut || Ok(()))
    }

    fn ops(&self) -> Vec<Op> {
        self.io.log.lock().unwrap().ops.clone()
    }

    fn attached_ops(&self) -> Vec<u32> {
        self.ops()
            .into_iter()
            .filter_map(|op| match op {
                Op::Attach(id) => Some(id),
                Op::Publish(..)
                | Op::Group(..)
                | Op::Return(_)
                | Op::PublishInfoKind(..)
                | Op::RevokeInfoKind(_)
                | Op::ReadInfoKindCell(_)
                | Op::WriteInfoKindCell(..) => None,
            })
            .collect()
    }
}

fn wide() -> ExtendWindow {
    ExtendWindow::new(1024, Instant::now() + Duration::from_secs(30)).unwrap()
}

fn ids(endpoints: &[AttachedEndpoint]) -> Vec<u32> {
    endpoints.iter().map(|endpoint| endpoint.id.0).collect()
}

fn delta_ids(delta: &TargetDelta) -> Vec<u32> {
    delta
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.0)
        .collect()
}

#[test]
fn extend_after_activation_attaches_only_new_ids_and_publishes_each_before_its_link() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 3);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend(first.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert!(receipt.failed.is_empty() && receipt.known.is_empty());
    assert!(receipt.deferred.endpoints.is_empty());

    let second = fixture.pass("b.so", 2);
    assert_eq!(delta_ids(&second), [3, 4], "the set appends only B");
    let receipt = harness.extend(second.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4]);

    // A resubmitted (overlapping) delta attaches nothing again.
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert!(receipt.attached.is_empty() && receipt.failed.is_empty());
    assert_eq!(
        receipt.known.iter().map(|id| id.0).collect::<Vec<_>>(),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(
        harness.attached_ops(),
        [0, 1, 2, 3, 4],
        "each ID attached once"
    );
    // Publish strictly precedes its own attach, with the attach-set object.
    let ops = harness.ops();
    for id in 0..5u32 {
        let publish = ops
            .iter()
            .position(|op| matches!(op, Op::Publish(endpoint, _) if *endpoint == id))
            .unwrap();
        let attach = ops.iter().position(|op| *op == Op::Attach(id)).unwrap();
        assert!(
            publish < attach,
            "endpoint {id} attached before publication"
        );
    }
    assert!(ops.contains(&Op::Publish(0, 0)) && ops.contains(&Op::Publish(3, 1)));
    assert_eq!(harness.links.len(), 5);
    // Attach instants rise with the clock, after each entry's checks.
    assert!(harness.book.attached.len() == 5 && harness.book.failed.is_empty());
}

#[test]
fn a_mid_extend_failure_keeps_link_custody_and_other_endpoints_active() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::new(64, None);
    harness.io.refuse.insert(1);
    harness.io.poison.insert(3);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 2, 4]);
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(1, false), (3, true)]);
    assert!(receipt.failed[0].reason.contains("kernel refused entry 1"));
    assert!(
        receipt.failed[1]
            .reason
            .contains("post-acquisition failure on 3")
    );
    // Entry 3's link is still owned; nothing was closed behind the receipt.
    assert_eq!(harness.links.len(), 4);
    assert_eq!(harness.io.log.lock().unwrap().live, 4);
    assert!(
        harness
            .links
            .iter()
            .any(|link| link.target == super::super::activation::InventoryLinkIdentity::Entry(3))
    );
    // A failed ID is never retried, even when resubmitted.
    harness.io.refuse.clear();
    harness.io.poison.clear();
    let again = harness.extend(
        TargetDelta {
            endpoints: fixture.set.endpoints().copied().collect(),
            objects: vec![],
            info_revoked: vec![],
        },
        &fixture.set,
    );
    assert!(again.attached.is_empty());
    assert_eq!(again.known.len(), 5);
}

#[test]
fn an_extend_with_a_changed_pin_refuses_that_object_before_publication() {
    let mut fixture = SetFixture::new(64);
    let a = fixture.pass("a.so", 2);
    let b = fixture.pass("b.so", 2);
    let mut harness = Harness::new(64, None);
    // Rewrite a.so in place after the set retained it.
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&fixture.paths[0])
        .unwrap()
        .write_all(b"changed")
        .unwrap();
    let mut both = a;
    both.append(b);
    let receipt = harness.extend(both, &fixture.set);
    assert_eq!(ids(&receipt.attached), [2, 3], "b.so stays extendable");
    assert_eq!(
        receipt.failed.iter().map(|f| f.id.0).collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(
        receipt
            .failed
            .iter()
            .all(|failure| failure.reason.contains("changed") && !failure.link_retained),
        "{:?}",
        receipt.failed
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::Publish(0 | 1, _) | Op::Attach(0 | 1))),
        "a changed object was published or attached"
    );
}

#[test]
fn an_id_outside_the_prepared_capacity_or_an_abi_mismatch_never_publishes() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 3);
    // The capture was prepared with N = 2: endpoint 2 is out of range.
    let mut harness = Harness::new(2, None);
    let mut bad = delta.clone();
    bad.endpoints[1].abi = p11scope_manifest::elf::ElfAbi::Ilp32;
    let receipt = harness.extend(bad, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0]);
    let reasons: Vec<&str> = receipt.failed.iter().map(|f| f.reason.as_str()).collect();
    assert!(reasons[0].contains("ABI"), "{reasons:?}");
    assert!(reasons[1].contains("exceeds N"), "{reasons:?}");
    assert_eq!(harness.attached_ops(), [0]);
}

#[test]
fn a_spent_window_defers_the_rest_and_a_later_extend_finishes_it() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend_with_custody(
        delta,
        &fixture.set,
        ExtendWindow::new(2, Instant::now() + Duration::from_secs(30)).unwrap(),
        &mut || Ok(()),
    );
    assert_eq!(ids(&receipt.attached), [0, 1]);
    assert_eq!(delta_ids(&receipt.deferred), [2, 3, 4]);
    let expired = harness.extend_with_custody(
        receipt.deferred,
        &fixture.set,
        ExtendWindow::new(8, Instant::now()).unwrap(),
        &mut || Ok(()),
    );
    assert!(expired.attached.is_empty());
    assert_eq!(delta_ids(&expired.deferred), [2, 3, 4]);
    let rest = harness.extend(expired.deferred, &fixture.set);
    assert_eq!(ids(&rest.attached), [2, 3, 4]);
}

#[test]
fn custody_lost_after_an_attach_fails_that_entry_with_its_link_and_defers_the_rest() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 4);
    let mut harness = Harness::new(64, Some(4242));
    let mut checks = 0;
    let receipt = harness.extend_with_custody(delta, &fixture.set, wide(), &mut || {
        checks += 1;
        if checks == 2 {
            Err("original exited".into())
        } else {
            Ok(())
        }
    });
    assert_eq!(ids(&receipt.attached), [0]);
    assert_eq!(receipt.failed.len(), 1);
    assert_eq!(receipt.failed[0].id.0, 1);
    assert!(
        receipt.failed[0].link_retained,
        "the suspect link stays owned"
    );
    assert!(receipt.failed[0].reason.contains("PID custody lost"));
    assert_eq!(delta_ids(&receipt.deferred), [2, 3]);
    assert!(matches!(
        harness.book.custody(),
        ScopeCustody::PidLost { .. }
    ));
    assert_eq!(harness.links.len(), 2);
}

#[test]
fn zero_windows_refuse() {
    assert!(ReadWindow::new(0, Instant::now()).is_err());
    assert!(ExtendWindow::new(0, Instant::now()).is_err());
    assert!(ReadWindow::new(1, Instant::now()).is_ok());
}

#[test]
fn pid_scope_without_a_live_original_pidfd_refuses_before_anything_loads() {
    // A start-time fallback pin is never PID-scope custody.
    let error = InventoryCapture::prepare_for_proof(
        CaptureScope::Pid(PidPin::test_proc_only(std::process::id())),
        budget(4),
        caller_budget(budget(4), 2).unwrap(),
        AttachBackend::Singles,
        false,
    )
    .err()
    .expect("a start-time pin was accepted");
    assert!(format!("{error:#}").contains("original pidfd"), "{error:#}");

    // An exited original refuses, whatever now holds its PID.
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pin = PidPin::open(child.id()).unwrap();
    child.wait().unwrap();
    let error = InventoryCapture::prepare_for_proof(
        CaptureScope::Pid(pin),
        budget(4),
        caller_budget(budget(4), 2).unwrap(),
        AttachBackend::Singles,
        false,
    )
    .err()
    .expect("an exited PID target was accepted");
    assert!(format!("{error:#}").contains("exited"), "{error:#}");

    // C5.11: the facade admits Multi; an unprivileged run fails only at
    // the object load, never at a backend refusal.
    if let Err(error) = InventoryCapture::prepare_for_proof(
        CaptureScope::System,
        budget(4),
        caller_budget(budget(4), 2).unwrap(),
        AttachBackend::Multi,
        false,
    ) {
        assert!(!format!("{error:#}").contains("Singles"), "{error:#}");
    }
}

#[test]
fn low_level_capture_cannot_bypass_live_host_admission() {
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    for backend in [AttachBackend::Multi, AttachBackend::Singles] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = InventoryCapture::prepare_with_host(
                CaptureScope::System,
                budget(1),
                caller_budget(budget(1), 1).unwrap(),
                backend,
                false,
                Err(refusal),
            )
            .err()
            .expect("low-level live constructor must refuse before object preparation");
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
        }
    }
}

#[test]
fn capture_activation_admits_pid_only_with_matching_live_custody() {
    let targets = InventoryTargets::for_capture(budget(4));
    let me = PidPin::open(std::process::id()).unwrap();
    super::super::activation::validate_capture_activation(
        &Scope::Pid(std::process::id()),
        Some(&me),
        AttachBackend::Singles,
        budget(4),
        &targets,
    )
    .unwrap();
    for (scope, pin, expected) in [
        (Scope::Pid(std::process::id()), None, "custody"),
        (Scope::Pid(std::process::id() + 1), Some(&me), "instead of"),
        (
            Scope::Pid(std::process::id()),
            Some(&PidPin::test_proc_only(std::process::id())),
            "original pidfd",
        ),
    ] {
        let error = super::super::activation::validate_capture_activation(
            &scope,
            pin,
            AttachBackend::Singles,
            budget(4),
            &targets,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
    // C5.11: the capture path admits Multi (its entries attach as groups).
    super::super::activation::validate_capture_activation(
        &Scope::System,
        None,
        AttachBackend::Multi,
        budget(4),
        &targets,
    )
    .unwrap();
}

#[test]
fn the_default_caller_budget_is_p_65536_with_exact_payload() {
    let mut totals = Vec::new();
    for (n, total) in [(4096, 4_259_840), (8192, 4_325_376)] {
        let endpoints = budget(n);
        let callers = default_caller_budget(endpoints).unwrap();
        assert_eq!(callers.pair_limit(), 65_536);
        assert_eq!(callers.endpoint_budget(), endpoints);
        assert_eq!(endpoints.payload_bytes(), n * 8);
        assert_eq!(callers.additional_payload_bytes(), n * 8 + 65_536 * 64);
        let payload = endpoints
            .payload_bytes()
            .checked_add(callers.additional_payload_bytes())
            .unwrap();
        assert_eq!(
            payload,
            n.checked_mul(16)
                .unwrap()
                .checked_add(65_536_u64.checked_mul(64).unwrap())
                .unwrap()
        );
        assert_eq!(payload, total);
        totals.push(payload);
    }
    assert_eq!(totals[1] - totals[0], 65_536);
}

#[test]
fn the_seen_set_bound_is_exactly_the_caller_use_capacity() {
    // C5.2 review fix 3: the coordinator withholds (never demotes) on a
    // full seen set only because the set fills exactly when the
    // insert-only CALLER_USE map does.
    use super::super::callers::{caller_use_capacity, seen_limit};
    for callers in [
        default_caller_budget(budget(4096)).unwrap(),
        CallerBudget::new(budget(4), 5, 4 * 8 + 5 * 64).unwrap(),
    ] {
        let capacity = caller_use_capacity(callers).unwrap();
        assert_eq!(u64::from(capacity), callers.pair_limit());
        assert_eq!(seen_limit(callers).unwrap(), capacity as usize);
        let mut book = test_book(4, seen_limit(callers).unwrap(), None);
        let batch = read_witnesses_from(
            None,
            &mut book,
            CapturePhase::Active,
            ReadWindow::new(1, Instant::now()).unwrap(),
        );
        assert_eq!(batch.pair_limit, capacity as usize);
    }
}

/// A scripted CALLER_USE map in BTreeMap key order, with a
/// kernel-faithful batch side: rows live in `nbuckets` hash buckets and a
/// batch step walks whole buckets from the continuation's start bucket
/// (v6.12 `__htab_map_lookup_and_delete_batch`: the in/out blobs carry a
/// u32 bucket index, a step stops at the first bucket that no longer fits,
/// and the final step reports ENOENT *with* its rows). `nbuckets == 0`
/// (Default) means 64 buckets, so small-cookie rows keep key order.
#[derive(Default)]
struct FakeRows {
    rows: BTreeMap<super::super::callers::CallerRowKey, (CallerObjectKey, Option<CallerObjectUse>)>,
    syscalls: usize,
    /// lookup() fails for rows with these cookies.
    unreadable: BTreeSet<u64>,
    /// lookup_batch() works (bucket order, skipping rows whose value is
    /// `None`: a real batch carries every pair's value, so a missing one
    /// vanished before the step). Otherwise it reports unsupported and the
    /// refresh falls back to per-key lookup.
    batch_supported: bool,
    batch_calls: usize,
    /// lookup_batch() fails with a transport error (never unsupported).
    fail_batch: bool,
    nbuckets: u32,
    /// Per-cookie batch visits (pairs a batch step returned): exact-once
    /// traversal pins.
    visits: BTreeMap<u64, usize>,
}

/// One fake batch step: the pairs, whether the walk ended (ENOENT),
/// and the out-batch start bucket.
type FakeBatchStep = (Vec<(CallerObjectKey, CallerObjectUse)>, bool, u32);

impl FakeRows {
    fn buckets(&self) -> u32 {
        if self.nbuckets == 0 {
            64
        } else {
            self.nbuckets
        }
    }

    fn bucket_of(nbuckets: u32, key: &CallerObjectKey) -> u32 {
        (key.image.task_cookie as u32) % nbuckets
    }

    /// One kernel-faithful batch step from `start`: whole buckets in
    /// index order while they fit in `max`, exactly like v6.12
    /// `__htab_map_lookup_and_delete_batch` (empty buckets are free, a
    /// first bucket that never fits is ENOSPC, passing the last bucket
    /// is ENOENT *with* the rows collected so far). Returns the pairs,
    /// whether the walk ended, and the out-batch start bucket.
    fn batch_step(&mut self, start: u32, max: usize) -> Result<FakeBatchStep> {
        let nbuckets = self.buckets();
        if start >= nbuckets {
            // The kernel's early ENOENT: nothing collected, no out write.
            return Ok((Vec::new(), true, start));
        }
        // Present rows per bucket, in key order within a bucket.
        let mut buckets: BTreeMap<u32, Vec<(CallerObjectKey, CallerObjectUse)>> = BTreeMap::new();
        for (key, value) in self.rows.values() {
            if let Some(value) = value {
                buckets
                    .entry(Self::bucket_of(nbuckets, key))
                    .or_default()
                    .push((*key, *value));
            }
        }
        let mut pairs = Vec::new();
        let mut bucket = start;
        while bucket < nbuckets {
            let Some(rows) = buckets.get(&bucket) else {
                bucket += 1;
                continue;
            };
            if rows.len() > max.saturating_sub(pairs.len()) {
                if pairs.is_empty() {
                    return Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into());
                }
                return Ok((pairs, false, bucket));
            }
            pairs.extend(rows.iter().copied());
            bucket += 1;
        }
        Ok((pairs, true, bucket))
    }
}

impl FakeRows {
    fn insert(&mut self, key: CallerObjectKey, value: Option<CallerObjectUse>) {
        self.rows
            .insert(super::super::callers::row_key(&key), (key, value));
    }
}

impl CallerUseIo for FakeRows {
    fn next_key(&mut self, after: Option<&CallerObjectKey>) -> Result<Option<CallerObjectKey>> {
        self.syscalls += 1;
        let next = match after {
            None => self.rows.values().next(),
            Some(key) => self
                .rows
                .range((
                    std::ops::Bound::Excluded(super::super::callers::row_key(key)),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                .map(|(_, row)| row),
        };
        Ok(next.map(|(key, _)| *key))
    }

    fn lookup(&mut self, key: &CallerObjectKey) -> Result<Option<CallerObjectUse>> {
        self.syscalls += 1;
        if self.unreadable.contains(&key.image.task_cookie) {
            bail!("lookup of cookie {} failed", key.image.task_cookie);
        }
        Ok(self
            .rows
            .get(&super::super::callers::row_key(key))
            .and_then(|(_, value)| *value))
    }

    fn lookup_batch(&mut self, after: Option<&BatchToken>, max: usize) -> Result<CallerBatchStep> {
        self.batch_calls += 1;
        if self.fail_batch {
            bail!("injected batch failure");
        }
        if !self.batch_supported {
            return Err(BatchUnsupported.into());
        }
        // Kernel-faithful: the token's first u32 is the start bucket
        // (`None`: from the beginning), and the out token carries the
        // next bucket — exactly what the kernel reads and writes.
        let start = after.map_or(0, BatchToken::bucket);
        let (pairs, completed, next) = self.batch_step(start, max)?;
        for (key, _) in &pairs {
            *self.visits.entry(key.image.task_cookie).or_default() += 1;
        }
        Ok(CallerBatchStep {
            pairs,
            completed,
            next_batch: (!completed).then(|| BatchToken::from_bucket(next)),
        })
    }
}

fn key(cookie: u64, object: u32) -> CallerObjectKey {
    CallerObjectKey {
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 7,
        },
        object_id: object,
        reserved: 0,
    }
}

fn value(tgid: u32, endpoint: u32) -> CallerObjectUse {
    CallerObjectUse {
        recorded_at_ns: 99,
        recent_bucket: 0,
        host_tgid: tgid,
        witness_endpoint: endpoint,
        flags: 1,
        reserved: 0,
        entry_count: 1,
    }
}

#[test]
fn the_caller_cursor_reports_each_row_once_and_keeps_every_invalid_row_as_integrity() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0))); // valid
    rows.insert(key(2, 0), Some(value(41, 1))); // foreign tgid under PID scope 40
    rows.insert(key(3, 0), Some(value(40, 3))); // endpoint 3 < N, unpublished
    rows.insert(key(4, 1), Some(value(40, 0))); // endpoint 0 is bound to object 0
    rows.insert(
        key(5, 0),
        Some(CallerObjectUse {
            flags: 3,
            ..value(40, 0)
        }),
    );
    rows.insert(
        CallerObjectKey {
            reserved: 1,
            ..key(6, 0)
        },
        Some(value(40, 0)),
    );
    rows.insert(key(7, 0), None); // vanished between key and lookup
    let mut cursor = CallerUseCursor::new(64);
    let published: BTreeMap<u32, u32> = [(0, 0), (1, 0)].into();
    let read = |cursor: &mut CallerUseCursor, rows: &mut FakeRows, max| {
        cursor.read_with(
            rows,
            max,
            Instant::now() + Duration::from_secs(5),
            4,
            |endpoint| published.get(&endpoint).copied(),
            |_, value| (value.host_tgid != 40).then(|| "foreign".to_string()),
        )
    };
    let first = read(&mut cursor, &mut rows, 3);
    assert_eq!(first.visited, 3);
    assert!(first.row_bound_reached && !first.sweep_completed);
    let second = read(&mut cursor, &mut rows, 100);
    assert!(second.sweep_completed && !second.row_bound_reached);
    let all_rows: Vec<u64> = first
        .rows
        .iter()
        .chain(&second.rows)
        .map(|(key, _)| key.image.task_cookie)
        .collect();
    assert_eq!(all_rows, [1]);
    let faults: Vec<(u64, CallerRowFault)> = first
        .faults
        .iter()
        .chain(&second.faults)
        .map(|(key, _, fault)| (key.image.task_cookie, fault.clone()))
        .collect();
    assert_eq!(
        faults,
        [
            (2, CallerRowFault::Rejected("foreign".into())),
            (3, CallerRowFault::UnpublishedEndpoint),
            (4, CallerRowFault::BindingMismatch { published: 0 }),
            (5, CallerRowFault::InvalidValue),
            (6, CallerRowFault::InvalidKey),
            (7, CallerRowFault::Vanished),
        ]
    );
    assert_eq!(cursor.occupancy(), 7);
    // A new sweep reports only the new row; old rows are never repeated.
    rows.insert(key(8, 0), Some(value(40, 1)));
    let third = read(&mut cursor, &mut rows, 100);
    assert!(third.sweep_completed);
    assert_eq!(third.rows.len(), 1);
    assert_eq!(third.rows[0].0.image.task_cookie, 8);
    assert!(third.faults.is_empty());
    assert_eq!(cursor.sweeps_completed(), 2);
}

#[test]
fn the_caller_cursor_is_bounded_by_its_deadline_and_seen_limit() {
    let mut rows = FakeRows::default();
    for cookie in 1..=4 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = CallerUseCursor::new(2);
    let expired = cursor.read_with(&mut rows, 10, Instant::now(), 4, |_| Some(0), |_, _| None);
    assert!(expired.deadline_reached && expired.visited == 0);
    assert_eq!(rows.syscalls, 0, "an expired deadline issues no syscall");
    let read = cursor.read_with(
        &mut rows,
        10,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert_eq!(read.rows.len(), 2);
    assert_eq!(read.unrecorded, 2, "rows past the bound are counted");
    assert_eq!(cursor.occupancy(), 2);
}

#[test]
fn witness_batches_name_the_attach_object_and_count_integrity_rows() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 1)));
    rows.insert(key(2, 5), Some(value(41, 0)));
    let published = book.published.clone();
    let read = book.cursor.read_with(
        &mut rows,
        16,
        Instant::now() + Duration::from_secs(5),
        8,
        |endpoint| published.get(&endpoint).map(|object| object.index()),
        |_, _| None,
    );
    let mut batch = read_witnesses_from(
        None,
        &mut book,
        CapturePhase::Active,
        ReadWindow::new(1, Instant::now()).unwrap(),
    );
    absorb_rows(&mut book, &mut batch, read);
    assert_eq!(batch.rows.len(), 1);
    assert_eq!(batch.rows[0].object, delta.endpoints[1].object);
    assert_eq!(batch.rows[0].endpoint, EndpointId(1));
    assert_eq!(batch.rows[0].domain, book.domain);
    assert_eq!(batch.integrity.len(), 1);
    assert!(batch.integrity[0].reason.contains("bound to object 0"));
    assert_eq!(batch.integrity_total, 1);
    assert_eq!(book.integrity_total, 1);
}

fn control(unavailable: u64) -> ImageIdentityControl {
    ImageIdentityControl {
        limit: 16_384,
        next_ticket: 3,
        unavailable,
        create_failures: 0,
        retry_exhausted: 0,
    }
}

fn health(caller: [u64; 4], usage: [u64; 3], unavailable: u64) -> CaptureHealth {
    CaptureHealth {
        caller_evidence: Some(caller),
        caller_control: Some(control(unavailable)),
        usage_evidence: Some(usage),
        evidence: Some([0; 9]),
        owner: Some(ThreadOwnerControl::default()),
        ..CaptureHealth::default()
    }
}

/// OD34: the 16,385th program image is a named, counted inventory gap, not
/// silence. A scripted caller map at the exact ticket limit (16,384 spent,
/// one identity refusal, one `IdentityUnavailable` pair failure) reads
/// through the real health seam and assesses to one regression naming both
/// counters with counts. The twin pins that a fresh budget stays quiet.
#[test]
fn quota_at_16384_tickets_names_identity_unavailable_with_counts() {
    use super::super::callers::{CallerHealthIo, read_caller_health_with};
    struct QuotaIo {
        unavailable: u64,
        identity_failures: u64,
    }
    impl CallerHealthIo for QuotaIo {
        fn evidence_cell(&mut self, index: u32) -> Result<u64> {
            Ok(if index == 1 {
                self.identity_failures
            } else {
                0
            })
        }
        fn identity_control(&mut self) -> Result<ImageIdentityControl> {
            Ok(ImageIdentityControl {
                limit: 16_384,
                next_ticket: 16_384,
                unavailable: self.unavailable,
                create_failures: 0,
                retry_exhausted: 0,
            })
        }
    }
    fn read(io: QuotaIo) -> CaptureHealth {
        let mut io = io;
        let read = read_caller_health_with(&mut io, Instant::now() + Duration::from_secs(1));
        assert!(read.failures.is_empty());
        CaptureHealth {
            caller_evidence: read.evidence,
            caller_control: read.control,
            usage_evidence: Some([0; 3]),
            evidence: Some([0; 9]),
            owner: Some(ThreadOwnerControl::default()),
            ..CaptureHealth::default()
        }
    }
    let mut book = test_book(8, 8, None);
    let fresh = read(QuotaIo {
        unavailable: 0,
        identity_failures: 0,
    });
    assert_eq!(fresh.caller_evidence, Some([0, 0, 0, 0]));
    assert_eq!(
        fresh.caller_control.map(|control| control.next_ticket),
        Some(16_384)
    );
    assert_eq!(regression(&mut book, &fresh), None);
    let quota = read(QuotaIo {
        unavailable: 1,
        identity_failures: 1,
    });
    let rose = regression(&mut book, &quota).expect("quota must regress");
    assert!(rose.contains("CALLER_EVIDENCE[1] 0->1"), "{rose}");
    assert!(
        rose.contains("COOKIE_CTL(unavailable,create_failures,retry_exhausted)[0] 0->1"),
        "{rose}"
    );
    assert_eq!(
        regression(&mut book, &quota),
        None,
        "the same quota counters regress once"
    );
}

#[test]
fn a_watch_counter_rise_is_one_regression_and_unreadable_health_is_unproven_not_sticky() {
    let mut book = test_book(8, 8, None);
    assert_eq!(regression(&mut book, &health([0; 4], [0; 3], 0)), None);
    let rose = regression(&mut book, &health([0, 0, 2, 0], [0; 3], 0)).unwrap();
    assert!(rose.contains("CALLER_EVIDENCE[2] 0->2"), "{rose}");
    // The same elevated counters are not a second regression.
    assert_eq!(
        regression(&mut book, &health([0, 0, 2, 0], [0; 3], 0)),
        None
    );
    let identity = regression(&mut book, &health([0, 0, 2, 0], [0, 1, 0], 4)).unwrap();
    assert!(identity.contains("USAGE_EVIDENCE[1]") && identity.contains("COOKIE_CTL"));
    // I5: unreadable health is unproven for that read only — never a
    // regression, never sticky — and the baseline stays, so a rise hidden
    // behind it is reported by the next readable read.
    let unreadable = CaptureHealth {
        failures: vec!["CALLER_EVIDENCE[0]: denied".into()],
        ..health([0, 0, 2, 0], [0, 1, 0], 4)
    };
    let assessed = assess_health(&mut book, &unreadable);
    assert_eq!(assessed.regression, None);
    assert!(
        assessed
            .unproven
            .as_deref()
            .is_some_and(|reason| reason.contains("unreadable")),
        "{assessed:?}"
    );
    let missing = CaptureHealth {
        owner: None,
        ..health([0, 0, 2, 0], [0, 1, 0], 4)
    };
    assert!(assess_health(&mut book, &missing).unproven.is_some());
    assert_eq!(
        assess_health(&mut book, &health([0, 0, 2, 0], [0, 1, 0], 4)),
        HealthAssessment::default(),
        "readable again: proven, nothing rose"
    );
    let _ = assess_health(&mut book, &unreadable);
    let hidden = assess_health(&mut book, &health([0, 0, 3, 0], [0, 1, 0], 4));
    assert!(
        hidden
            .regression
            .as_deref()
            .is_some_and(|reason| reason.contains("CALLER_EVIDENCE[2] 2->3")),
        "{hidden:?}"
    );
    assert_eq!(hidden.unproven, None);
}

#[test]
fn a_cookie_answer_needs_the_pidfd_live_before_and_after_the_lookup() {
    let domain = NativeDomainId::mint();
    let found = query_cookie_with(
        domain,
        || Ok(false),
        |value| {
            *value = 17;
            Ok(())
        },
    );
    assert_eq!(found, CookieQuery::Cookie(DomainCookie::new(domain, 17)));
    let CookieQuery::Cookie(cookie) = found else {
        unreachable!()
    };
    assert_eq!(cookie.domain(), domain);
    assert_ne!(NativeDomainId::mint(), domain, "domains are never shared");
    let absent = query_cookie_with(
        domain,
        || Ok(false),
        |_| Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
    );
    assert_eq!(absent, CookieQuery::NoCookie);
    let mut looked_up = false;
    let before = query_cookie_with(
        domain,
        || Ok(true),
        |_| {
            looked_up = true;
            Ok(())
        },
    );
    assert_eq!(before, CookieQuery::Exited);
    assert!(!looked_up, "a dead pidfd is never looked up");
    let polls = std::cell::Cell::new(0);
    let after = query_cookie_with(
        domain,
        || {
            polls.set(polls.get() + 1);
            Ok(polls.get() > 1)
        },
        |value| {
            *value = 17;
            Ok(())
        },
    );
    assert_eq!(
        after,
        CookieQuery::Exited,
        "exit during the lookup voids it"
    );
    assert!(matches!(
        query_cookie_with(domain, || Ok(false), |_| Ok(())),
        CookieQuery::Unavailable(reason) if reason.contains("zero")
    ));
}

#[test]
fn pid_scope_marks_an_exec_of_its_target_and_ignores_other_processes() {
    let mut book = test_book(8, 8, Some(40));
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_EXEC;
    record.pid_tgid = (41u64 << 32) | 41;
    record.hook_ts_ns = 5;
    book.observe_record(&record);
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    record.pid_tgid = (40u64 << 32) | 40;
    record.hook_ts_ns = 6;
    book.observe_record(&record);
    record.hook_ts_ns = 9;
    book.observe_record(&record);
    assert!(
        matches!(book.custody(), ScopeCustody::PidUnproven { at_ns: 6, ref reason } if reason.contains("exec")),
        "{:?}",
        book.custody()
    );
    let mut system = test_book(8, 8, None);
    system.observe_record(&record);
    assert_eq!(system.custody(), ScopeCustody::System);
}

// ---- Review fixes (RED first) ----

fn owner(poison: u64, admission: u64, reclamation: u64) -> ThreadOwnerControl {
    ThreadOwnerControl {
        limit: 64,
        poison,
        admission_failures: admission,
        reclamation_failures: reclamation,
        ..ThreadOwnerControl::default()
    }
}

fn full_health(evidence: [u64; 9], owner: ThreadOwnerControl) -> CaptureHealth {
    CaptureHealth {
        evidence: Some(evidence),
        owner: Some(owner),
        ..health([0; 4], [0; 3], 0)
    }
}

#[test]
fn owner_poison_owner_failures_and_any_evidence_rise_are_regressions() {
    // I1: scope_auth drops every entry once OWNER_CTL is poisoned, and an
    // ABI refusal drops an entry counting only EVIDENCE; both silence use.
    let mut book = test_book(8, 8, None);
    assert_eq!(
        regression(&mut book, &full_health([0; 9], owner(0, 0, 0))),
        None
    );
    let poison = regression(&mut book, &full_health([0; 9], owner(1, 0, 0)));
    assert!(
        poison.as_deref().is_some_and(|r| r.contains("poison")),
        "{poison:?}"
    );
    assert_eq!(
        regression(&mut book, &full_health([0; 9], owner(1, 0, 0))),
        None,
        "one poison transition is one regression"
    );
    let failures = regression(&mut book, &full_health([0; 9], owner(1, 1, 0)));
    assert!(
        failures
            .as_deref()
            .is_some_and(|r| r.contains("admission_failures")),
        "{failures:?}"
    );
    let reclamation = regression(&mut book, &full_health([0; 9], owner(1, 1, 2)));
    assert!(
        reclamation
            .as_deref()
            .is_some_and(|r| r.contains("reclamation_failures")),
        "{reclamation:?}"
    );
    for cell in 0..9 {
        let mut evidence = [0; 9];
        evidence[cell] = 1;
        let mut fresh = test_book(8, 8, None);
        let rose = regression(&mut fresh, &full_health(evidence, owner(0, 0, 0)));
        assert!(
            rose.as_deref()
                .is_some_and(|r| r.contains(&format!("EVIDENCE[{cell}]"))),
            "EVIDENCE[{cell}] rise was not a regression: {rose:?}"
        );
    }
}

#[test]
fn an_older_deferred_backlog_attaches_after_a_newer_delta() {
    // I6: extend(new) before the older deferred IDs must not fail them.
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 4);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend_with_custody(
        first,
        &fixture.set,
        ExtendWindow::new(1, Instant::now() + Duration::from_secs(30)).unwrap(),
        &mut || Ok(()),
    );
    assert_eq!(ids(&receipt.attached), [0]);
    let backlog = receipt.deferred;
    let newer = fixture.pass("b.so", 2);
    assert_eq!(ids(&harness.extend(newer, &fixture.set).attached), [4, 5]);
    let older = harness.extend(backlog, &fixture.set);
    assert!(older.failed.is_empty(), "{:?}", older.failed);
    assert_eq!(ids(&older.attached), [1, 2, 3]);
    // The table stays sorted for the per-ID binary searches, and an ID is
    // never recorded twice.
    assert_eq!(harness.targets.entry_ids(), [0, 1, 2, 3, 4, 5]);
    let again = InventoryEndpoint {
        id: 2,
        object: PinnedObjectId(0),
        file_offset: 0,
        abi: p11scope_manifest::elf::ElfAbi::Lp64,
        info_kind: None,
    };
    let error = harness.targets.record_entry(again).unwrap_err();
    assert!(
        format!("{error:#}").contains("already recorded"),
        "{error:#}"
    );
    assert_eq!(harness.targets.entry_ids(), [0, 1, 2, 3, 4, 5]);
}

#[test]
fn a_row_inserted_behind_the_cursor_mid_sweep_is_reported_next_sweep() {
    // M5: hash order puts a new row before the cursor; never lost.
    let mut rows = FakeRows::default();
    for cookie in [10, 20, 30] {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = CallerUseCursor::new(64);
    let read = |cursor: &mut CallerUseCursor, rows: &mut FakeRows, max| {
        cursor.read_with(
            rows,
            max,
            Instant::now() + Duration::from_secs(5),
            4,
            |_| Some(0),
            |_, _| None,
        )
    };
    let first = read(&mut cursor, &mut rows, 2);
    assert_eq!(first.rows.len(), 2);
    rows.insert(key(5, 0), Some(value(40, 0)));
    let rest = read(&mut cursor, &mut rows, 100);
    assert!(rest.sweep_completed);
    assert_eq!(
        rest.rows
            .iter()
            .map(|(k, _)| k.image.task_cookie)
            .collect::<Vec<_>>(),
        [30]
    );
    let next = read(&mut cursor, &mut rows, 100);
    assert!(next.sweep_completed);
    assert_eq!(
        next.rows
            .iter()
            .map(|(k, _)| k.image.task_cookie)
            .collect::<Vec<_>>(),
        [5],
        "the row behind the cursor arrives in the next sweep"
    );
}

#[test]
fn an_emfile_attach_stops_the_window_defers_and_retries_without_republishing() {
    // I4: descriptor exhaustion is not an entry failure. The entry stays
    // published-unattached; a later extend retries only its attach.
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::new(64, None);
    harness.io.emfile.insert(2);
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.fd_exhausted);
    assert_eq!(ids(&receipt.attached), [0, 1]);
    assert!(receipt.failed.is_empty(), "{:?}", receipt.failed);
    assert_eq!(delta_ids(&receipt.deferred), [2, 3, 4]);
    assert!(harness.book.published.contains_key(&2) && !harness.book.knows(2));
    assert!(
        !harness.book.published.contains_key(&3),
        "the window stopped at EMFILE"
    );
    harness.io.emfile.clear();
    let retry = harness.extend(receipt.deferred, &fixture.set);
    assert!(!retry.fd_exhausted && retry.failed.is_empty(), "{retry:?}");
    assert_eq!(ids(&retry.attached), [2, 3, 4]);
    let publishes_of_2 = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(2, _)))
        .count();
    assert_eq!(publishes_of_2, 1, "the retry republished");
    assert_eq!(harness.attached_ops(), [0, 1, 2, 3, 4]);
}

#[test]
fn the_fd_preflight_refuses_a_named_fds_capacity() {
    // N + 2 roots + DISCOVERY + reserve must fit the free soft
    // limit; the optional INFO ring is never preflighted (its
    // open is the soft probe).
    let need = 128 + 3 + FD_RESERVE;
    assert!(fd_preflight(AttachBackend::Singles, 128, need + 10, 10).is_ok());
    let refused = fd_preflight(AttachBackend::Singles, 128, need + 10, 11).unwrap_err();
    assert_eq!(refused.resource, FD_RESOURCE);
    assert!(
        refused.to_string().starts_with("capacity limited (fds)"),
        "{refused}"
    );
    let error = anyhow::Error::new(refused.clone());
    assert_eq!(
        error.downcast_ref::<CaptureCapacityLimited>(),
        Some(&refused)
    );
    assert!(
        fd_preflight(AttachBackend::Singles, u64::MAX, 1 << 20, 0).is_err(),
        "N saturates, never wraps"
    );
    assert!(fds_in_use().unwrap() > 2);
}

fn stat(state: char, start_time: u64) -> std::io::Result<LeaderStat> {
    Ok(LeaderStat {
        state,
        flags: 0x40_0000,
        start_time,
    })
}

#[test]
fn custody_polls_prove_the_pidfd_and_the_leader_thread() {
    assert_eq!(
        poll_custody_with(Some(7), || Ok(false), || stat('S', 7)),
        CustodyPoll::Held
    );
    // Probe-backed: a leader that exited while a worker runs silences the
    // OneProcess entries though the pidfd stays live.
    for state in ['Z', 'X'] {
        assert!(matches!(
            poll_custody_with(Some(7), || Ok(false), || stat(state, 7)),
            CustodyPoll::Unproven(reason) if reason.contains("leader")
        ));
    }
    assert!(matches!(
        poll_custody_with(Some(7), || Ok(false), || stat('R', 8)),
        CustodyPoll::Unproven(reason) if reason.contains("start time")
    ));
    assert!(matches!(
        poll_custody_with(Some(7), || Ok(false), || Err(std::io::Error::from_raw_os_error(libc::EACCES))),
        CustodyPoll::Unproven(reason) if reason.contains("unreadable")
    ));
    let mut read = false;
    assert!(matches!(
        poll_custody_with(
            Some(7),
            || Ok(true),
            || {
                read = true;
                stat('S', 7)
            }
        ),
        CustodyPoll::Exited
    ));
    assert!(!read, "an exited pidfd is never followed by a stat read");
    let polls = std::cell::Cell::new(0);
    assert!(
        matches!(
            poll_custody_with(
                Some(7),
                || {
                    polls.set(polls.get() + 1);
                    Ok(polls.get() > 1)
                },
                || stat('Z', 7)
            ),
            CustodyPoll::Exited
        ),
        "an exit during the stat read voids it"
    );
    // The live test process: its leader runs.
    let me = PidPin::open(std::process::id()).unwrap();
    assert_eq!(poll_custody(Some(&me)), CustodyPoll::Held);
    assert!(matches!(poll_custody(None), CustodyPoll::Lost(_)));

    // Unproven is dated at the last held poll, sticky, first reason wins.
    let mut book = test_book(8, 8, Some(40));
    book.absorb_poll(CustodyPoll::Held, 150);
    book.absorb_poll(CustodyPoll::Unproven("leader exited".into()), 300);
    book.absorb_poll(CustodyPoll::Held, 400);
    book.absorb_poll(CustodyPoll::Unproven("other".into()), 500);
    assert_eq!(
        book.custody(),
        ScopeCustody::PidUnproven {
            at_ns: 150,
            reason: "leader exited".into()
        }
    );
    book.absorb_poll(CustodyPoll::Lost("the PID target exited".into()), 600);
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidLost { at_ns: 150, ref reason } if reason.contains("PID custody lost")
    ));
    let mut system = test_book(8, 8, None);
    system.absorb_poll(CustodyPoll::Unproven("x".into()), 1);
    assert_eq!(system.custody(), ScopeCustody::System);
}

#[test]
fn original_pid_exit_fact_requires_the_retained_pidfd_and_exact_scope() {
    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = OwnedChild(
        std::process::Command::new("/bin/sleep")
            .arg("60")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pin = PidPin::open(child.0.id()).unwrap();
    let scope = ScopeIncarnation {
        pid: pin.pid(),
        start_time: pin.start_time(),
    };
    let budget = InventoryBudget::new(1, 8).unwrap();
    let mut book = CaptureBook::new(budget, 1, Some(scope), 100);
    poll_book(&mut book, Some(&pin));
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    poll_book(&mut book, Some(&pin));
    let ScopeCustody::PidExited { proof, .. } = book.custody() else {
        panic!("a successful original pidfd poll must retain the exit fact");
    };
    assert_eq!((proof.domain(), proof.scope()), (book.domain, scope));
    let mut missing_after_exit = CaptureBook::new(budget, 1, Some(scope), 100);
    poll_book(&mut missing_after_exit, Some(&pin));
    assert!(matches!(
        missing_after_exit.custody(),
        ScopeCustody::PidExited { .. }
    ));
    poll_book(&mut missing_after_exit, None);
    assert!(
        matches!(missing_after_exit.custody(), ScopeCustody::PidLost { .. }),
        "a later missing original pin must revoke the exit fact"
    );
    let fallback = PidPin::test_proc_only(std::process::id());
    let fallback_scope = ScopeIncarnation {
        pid: fallback.pid(),
        start_time: fallback.start_time(),
    };
    assert!(
        OriginalPidExit::from_poll(book.domain, fallback_scope, &fallback, &CustodyPoll::Exited)
            .is_none()
    );
    for wrong in [
        ScopeIncarnation {
            pid: scope.pid + 1,
            ..scope
        },
        ScopeIncarnation {
            start_time: scope.start_time.map(|start| start + 1),
            ..scope
        },
        ScopeIncarnation {
            start_time: None,
            ..scope
        },
    ] {
        assert!(
            OriginalPidExit::from_poll(book.domain, wrong, &pin, &CustodyPoll::Exited).is_none()
        );
    }
    let failed_poll = poll_custody_with(
        scope.start_time,
        || Err("owned pidfd poll failed".into()),
        || stat('S', scope.start_time.unwrap()),
    );
    assert!(matches!(failed_poll, CustodyPoll::Lost(_)));
    assert!(OriginalPidExit::from_poll(book.domain, scope, &pin, &failed_poll).is_none());
    // An error after the exit fact revokes it even though the first loss
    // and its public text remain sticky.
    book.absorb_poll(failed_poll, 200);
    assert!(matches!(book.custody(), ScopeCustody::PidLost { .. }));
    let mut earlier = CaptureBook::new(budget, 1, Some(scope), 100);
    earlier.mark_unproven(90, "an earlier exec was unproven".into());
    poll_book(&mut earlier, Some(&pin));
    assert!(matches!(earlier.custody(), ScopeCustody::PidLost { .. }));
    let mut missing = CaptureBook::new(budget, 1, Some(scope), 100);
    poll_book(&mut missing, None);
    poll_book(&mut missing, Some(&pin));
    assert!(
        matches!(missing.custody(), ScopeCustody::PidLost { .. }),
        "later exit cannot upgrade an earlier missing pin"
    );
}

#[test]
fn pid_scope_lifecycle_loss_makes_custody_unproven() {
    // I3: ring loss, malformed records, and a failed discovery quantum may
    // have hidden an exec of the target.
    let ring = CaptureHealth {
        discovery_counters: Some([2, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    };
    let mut book = test_book(8, 8, Some(40));
    book.health_ns = 170;
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([0; 5]),
        ..CaptureHealth::default()
    });
    assert_eq!(book.custody(), ScopeCustody::PidHeld);
    book.observe_lifecycle(&ring);
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 170, ref reason } if reason.contains("ring loss 0 -> 2")
    ));

    let mut book = test_book(8, 8, Some(40));
    book.observe_lifecycle(&CaptureHealth {
        malformed_discovery: 1,
        ..CaptureHealth::default()
    });
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 100, ref reason } if reason.contains("malformed")
    ));

    let mut book = test_book(8, 8, Some(40));
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let batch = service_with(&mut book, window, |_, _, _| {
        let failure = super::super::activation::InventoryDispatchFailure {
            record: None,
            error: anyhow::anyhow!("short DISCOVERY record"),
            dispatched: 0,
        };
        (Err(failure), true, None)
    });
    assert!(batch.failure.is_some());
    assert!(!batch.head_pending && !batch.drained());
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { ref reason, .. } if reason.contains("short DISCOVERY record")
    ));

    // System scope has no custody: its loss rides the batches instead.
    let mut system = test_book(8, 8, None);
    system.observe_lifecycle(&ring);
    assert_eq!(system.custody(), ScopeCustody::System);
}

#[test]
fn a_system_lifecycle_loss_rides_every_later_batch() {
    // C5.2 D4: system scope has no custody, but a lost exec or exit record
    // may belong to any watched caller: the earliest loss is sticky on
    // every later batch. PID scope keeps reporting it as unproven custody.
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    let ring = |loss| CaptureHealth {
        discovery_counters: Some([loss, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    };
    let mut system = test_book(8, 8, None);
    system.observe_lifecycle(&ring(0));
    let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
    assert_eq!(batch.lifecycle_loss, None);
    system.health_ns = 170;
    system.observe_lifecycle(&ring(2));
    system.health_ns = 190;
    system.observe_lifecycle(&ring(3));
    for _ in 0..2 {
        let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
        assert!(
            matches!(&batch.lifecycle_loss, Some(LifecycleLoss { at_ns: 170, reason })
                if reason.contains("ring loss 0 -> 2")),
            "{:?}",
            batch.lifecycle_loss
        );
        assert_eq!(batch.custody, ScopeCustody::System);
    }

    let mut system = test_book(8, 8, None);
    let failed = service_with(&mut system, window(), |_, _, _| {
        let failure = super::super::activation::InventoryDispatchFailure {
            record: None,
            error: anyhow::anyhow!("short DISCOVERY record"),
            dispatched: 0,
        };
        (Err(failure), true, None)
    });
    assert!(failed.failure.is_some());
    let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
    assert!(
        matches!(&batch.lifecycle_loss, Some(LifecycleLoss { at_ns: 100, reason })
            if reason.contains("short DISCOVERY record")),
        "{:?}",
        batch.lifecycle_loss
    );

    let mut pid = test_book(8, 8, Some(40));
    pid.observe_lifecycle(&ring(2));
    let batch = read_witnesses_from(None, &mut pid, CapturePhase::Active, window());
    assert_eq!(batch.lifecycle_loss, None);
    assert!(matches!(batch.custody, ScopeCustody::PidUnproven { .. }));
}

#[test]
fn a_row_naming_a_failed_endpoint_is_integrity_not_a_witness() {
    // M1: a failed endpoint's link may be suspect; its rows never witness.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    book.failed.insert(1, "post-acquisition failure".into());
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 1)));
    let published = book.published.clone();
    let failed = book.failed.clone();
    let read = book.cursor.read_with(
        &mut rows,
        16,
        Instant::now() + Duration::from_secs(5),
        8,
        |endpoint| published.get(&endpoint).map(|object| object.index()),
        |_, value| witness_rejection(&failed, None, value),
    );
    let mut batch = read_witnesses_from(
        None,
        &mut book,
        CapturePhase::Active,
        ReadWindow::new(1, Instant::now()).unwrap(),
    );
    absorb_rows(&mut book, &mut batch, read);
    assert_eq!(batch.rows.len(), 1);
    assert_eq!(batch.rows[0].endpoint, EndpointId(0));
    assert_eq!(batch.integrity.len(), 1);
    assert!(
        batch.integrity[0].reason.contains("failed its attach"),
        "{:?}",
        batch.integrity
    );
    assert_eq!(
        witness_rejection(&BTreeMap::new(), Some(40), &value(41, 0)).as_deref(),
        Some("host tgid 41 is outside PID scope 40")
    );
}

#[test]
fn a_sweep_that_skipped_a_row_completes_with_gaps() {
    // M4: a lookup failure (or the seen bound) leaves that sweep with gaps.
    let mut rows = FakeRows::default();
    for cookie in [1, 2, 3] {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    rows.unreadable.insert(2);
    let mut cursor = CallerUseCursor::new(64);
    let read = |cursor: &mut CallerUseCursor, rows: &mut FakeRows| {
        cursor.read_with(
            rows,
            100,
            Instant::now() + Duration::from_secs(5),
            4,
            |_| Some(0),
            |_, _| None,
        )
    };
    let first = read(&mut cursor, &mut rows);
    assert!(
        first.sweep_completed && first.sweep_gaps,
        "{:?}",
        first.read_failures
    );
    assert_eq!(first.rows.len(), 2);
    rows.unreadable.clear();
    let second = read(&mut cursor, &mut rows);
    assert!(second.sweep_completed && !second.sweep_gaps);
    assert_eq!(second.rows.len(), 1, "the skipped row arrives next sweep");
    let mut bounded = CallerUseCursor::new(1);
    let read = bounded.read_with(
        &mut rows,
        100,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert!(read.sweep_completed && read.sweep_gaps && read.unrecorded == 2);
}

#[test]
fn a_failure_makes_every_later_read_unsettled() {
    // M2: once a capture fails its producers detach: never a settled read.
    let mut capture = InventoryCapture {
        state: CaptureState::Moving,
        book: test_book(8, 8, None),
    };
    capture.fail_with("activation failed".into());
    let batch = capture.read_witnesses(ReadWindow::new(1, Instant::now()).unwrap());
    assert!(batch.unsettled);
    assert!(
        batch.health_unproven.is_some(),
        "no object: health unproven"
    );
    assert_eq!(batch.health_regression, None);
}

#[test]
fn cookies_compare_only_within_their_domain() {
    // M6: one minting point; a ticket never equals another domain's.
    let (one, two) = (NativeDomainId::mint(), NativeDomainId::mint());
    assert_ne!(one, two);
    assert_eq!(DomainCookie::new(one, 5), DomainCookie::new(one, 5));
    assert_ne!(DomainCookie::new(one, 5), DomainCookie::new(two, 5));
    let row = WitnessRow {
        domain: two,
        image: ImageIdentity {
            task_cookie: 5,
            exec_id: 1,
        },
        object: SetFixture::new(4).pass("a.so", 1).endpoints[0].object,
        endpoint: EndpointId(0),
        host_tgid: 1,
        recorded_at_ns: 1,
        entry_count: 1,
    };
    assert_eq!(row.cookie(), DomainCookie::new(two, 5));
    assert_eq!(row.cookie().domain(), two);
}

#[test]
fn a_leader_with_pf_exiting_is_unproven_and_polls_stamp_before_the_read() {
    // C3 closure 3: an exiting leader (PF_EXITING, stat field 9) has not
    // reached `Z` yet but its entries are going away.
    let exiting = || {
        Ok(LeaderStat {
            state: 'R',
            flags: 0x40_0004,
            start_time: 7,
        })
    };
    assert!(matches!(
        poll_custody_with(Some(7), || Ok(false), exiting),
        CustodyPoll::Unproven(reason) if reason.contains("exiting")
    ));
    // The real stat of this process parses to its start time, not exiting.
    let me = read_leader_stat(std::process::id()).unwrap();
    assert_eq!(
        me.start_time,
        crate::process::process_start_time(std::process::id()).unwrap()
    );
    assert_eq!(me.flags & 0x4, 0);
    // The held instant is the one taken before the stat read: a leader
    // that exits during the read is never claimed held past it.
    let mut book = test_book(8, 8, Some(40));
    let clock = std::cell::Cell::new(200);
    poll_into(&mut book, &mut || clock.get(), || {
        clock.set(900);
        CustodyPoll::Held
    });
    assert_eq!(book.held_ns, 200);
}

#[test]
fn a_read_with_unproven_health_is_unsettled() {
    // C3 closure 4: a read whose health is unproven is never a settled
    // terminal read, so it can never close a watch as clean.
    let mut book = test_book(8, 8, None);
    let batch = read_witnesses_from(
        None,
        &mut book,
        CapturePhase::Retired,
        ReadWindow::new(1, Instant::now()).unwrap(),
    );
    assert!(batch.health_unproven.is_some());
    assert!(batch.unsettled, "{batch:?}");
}

#[test]
fn a_batch_carries_its_custody_proof_instant() {
    // Closure 2 I-1(b): PID scope reports the last held poll; the machine
    // has no custody to prove.
    let mut book = test_book(8, 8, Some(40));
    book.absorb_poll(CustodyPoll::Held, 170);
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    let batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window());
    assert_eq!(batch.custody_proven_ns, Some(170));
    let mut system = test_book(8, 8, None);
    let batch = read_witnesses_from(None, &mut system, CapturePhase::Active, window());
    assert_eq!(batch.custody_proven_ns, None);
}

#[test]
fn a_quantum_ending_at_a_busy_head_is_tagged_and_not_drained() {
    // M1/M2 (C4 review): the facade tags the batch with its own domain and
    // reports a busy head, so an empty read never passes for a drain.
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut book = test_book(8, 8, None);
    let domain = book.domain;

    let batch = service_with(&mut book, window, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), true, None)
    });
    assert_eq!(batch.domain, domain);
    assert!(batch.head_pending && !batch.drained());

    let batch = service_with(&mut book, window, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), false, None)
    });
    assert!(!batch.head_pending && batch.drained());

    // A bound or deadline stop already says "not drained": the flag stays
    // reserved for an otherwise-empty read.
    let batch = service_with(&mut book, window, |_, _, _| {
        let service = InventoryDiscoveryService {
            deadline_reached: true,
            ..InventoryDiscoveryService::default()
        };
        (Ok(service), true, None)
    });
    assert!(!batch.head_pending && !batch.drained());
}

/// A live child to pin, killed and reaped by `end`.
struct PinnedChild(std::process::Child);

impl PinnedChild {
    fn spawn() -> Self {
        Self(
            std::process::Command::new("sleep")
                .arg("30")
                .die_with_parent()
                .spawn()
                .expect("spawn sleep"),
        )
    }

    fn pin(&self) -> PidPin {
        PidPin::open(self.0.id()).expect("pin the child")
    }

    fn end(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for PinnedChild {
    fn drop(&mut self) {
        self.end();
    }
}

#[test]
fn reads_after_stop_repoll_custody_instead_of_reusing_the_last_poll() {
    // C5.2 M-3: a retiring or retired read reports custody as of its own
    // poll: a held poll advances the proof instant past the last active
    // poll, and an exit after stop reads lost, never a stale `PidHeld`.
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    let mut child = PinnedChild::spawn();
    let pid = child.0.id();
    let mut retiring = RetiringCapture {
        inner: RetiringInner::Unactivated(Some(child.pin())),
        book: test_book(8, 8, Some(pid)),
        failure: None,
    };
    let batch = retiring.read_witnesses(window());
    assert_eq!(batch.custody, ScopeCustody::PidHeld);
    assert!(
        batch.custody_proven_ns.is_some_and(|proven| proven > 100),
        "the retiring read reused the active poll: {:?}",
        batch.custody_proven_ns
    );
    child.end();
    let batch = retiring.read_witnesses(window());
    assert!(
        matches!(&batch.custody, ScopeCustody::PidLost { reason, .. } if reason.contains("exited")),
        "{:?}",
        batch.custody
    );

    let mut child = PinnedChild::spawn();
    let pid = child.0.id();
    let mut retired = RetiredCapture {
        inner: None,
        unactivated_pin: Some(child.pin()),
        book: test_book(8, 8, Some(pid)),
        cleanup: CleanupSummary::default(),
        failure: None,
    };
    let batch = retired.read_witnesses(window());
    assert_eq!(batch.custody, ScopeCustody::PidHeld);
    assert!(
        batch.custody_proven_ns.is_some_and(|proven| proven > 100),
        "the retired read reused the active poll: {:?}",
        batch.custody_proven_ns
    );
    child.end();
    let batch = retired.read_witnesses(window());
    assert!(
        matches!(&batch.custody, ScopeCustody::PidLost { reason, .. } if reason.contains("exited")),
        "{:?}",
        batch.custody
    );
}

/// A drained discovery quantum at `at_ns` (scripted clock).
fn drained_service(book: &mut CaptureBook, at_ns: u64) {
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let batch = service_with_clock(book, window, &mut || at_ns, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), false, None)
    });
    assert!(batch.drained());
}

/// The C5.2 review scenario up to the clean health read: the ring was
/// last proven drained at 60; a nonleader exec at 150 left a malformed
/// record that is still in the ring when health reads clean at 200.
fn book_with_a_pending_bad_record(scope_pid: Option<u32>) -> CaptureBook {
    let mut book = CaptureBook::new(
        budget(8),
        8,
        scope_pid.map(|pid| ScopeIncarnation {
            pid,
            start_time: None,
        }),
        50,
    );
    drained_service(&mut book, 60);
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([0; 5]),
        ..CaptureHealth::default()
    });
    book.health_ns = 200;
    book
}

#[test]
fn an_undatable_lifecycle_loss_is_dated_at_the_last_proven_drain() {
    // C5.2 review fix 1: a record that cannot be decoded (or decodes as
    // malformed) carries no instant and may have sat in the ring before
    // the last clean health read. It is dated at the start of the last
    // drain that emptied the ring, never at that health read.
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    for scope in [Some(40), None] {
        // The service at 220 cannot decode the pending record.
        let mut book = book_with_a_pending_bad_record(scope);
        let failed = service_with_clock(&mut book, window, &mut || 220, |_, _, _| {
            let failure = super::super::activation::InventoryDispatchFailure {
                record: None,
                error: anyhow::anyhow!("short DISCOVERY record"),
                dispatched: 0,
            };
            (Err(failure), true, None)
        });
        assert!(failed.failure.is_some());
        let at = match (book.custody(), book.lifecycle_loss()) {
            (ScopeCustody::PidUnproven { at_ns, .. }, None) => at_ns,
            (ScopeCustody::System, Some(loss)) => loss.at_ns,
            other => panic!("{other:?}"),
        };
        assert_eq!(at, 60, "{scope:?}: dated past the last proven drain");

        // The drain at 220 dequeues it as malformed; health at 260 sees
        // the count. The drain at 220 itself proves nothing about it.
        let mut book = book_with_a_pending_bad_record(scope);
        drained_service(&mut book, 220);
        book.observe_lifecycle(&CaptureHealth {
            discovery_counters: Some([0; 5]),
            malformed_discovery: 1,
            ..CaptureHealth::default()
        });
        let at = match (book.custody(), book.lifecycle_loss()) {
            (ScopeCustody::PidUnproven { at_ns, .. }, None) => at_ns,
            (ScopeCustody::System, Some(loss)) => loss.at_ns,
            other => panic!("{other:?}"),
        };
        assert_eq!(at, 60, "{scope:?}: dated past the drain before the read");
    }
    // Ring loss is a producer counter: it rose after the last health read
    // that saw it lower, so that read still dates it.
    let mut book = book_with_a_pending_bad_record(Some(40));
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([3, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    });
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 200, .. }
    ));
}

#[test]
fn a_serviced_drain_carries_its_high_water_fill() {
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    for (outcome, expected) in [
        (Ok(InventoryDiscoveryService::default()), Some(1_234u64)),
        (
            Err(super::super::activation::InventoryDispatchFailure {
                record: None,
                error: anyhow::anyhow!("short DISCOVERY record"),
                dispatched: 0,
            }),
            Some(5_678u64),
        ),
    ] {
        let mut book = book_with_a_pending_bad_record(Some(40));
        let batch = service_with_clock(&mut book, window, &mut || 100, |_, _, _| {
            (outcome, false, expected)
        });
        assert_eq!(batch.drain_high_water_bytes, expected);
    }
    // A drain that sampled nothing reports none.
    let mut book = book_with_a_pending_bad_record(Some(40));
    let batch = service_with_clock(&mut book, window, &mut || 100, |_, _, _| {
        (Ok(InventoryDiscoveryService::default()), false, None)
    });
    assert_eq!(batch.drain_high_water_bytes, None);
}

/// A discovery quantum that fails to decode a record at `at_ns`.
fn failed_service(book: &mut CaptureBook, at_ns: u64) {
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let batch = service_with_clock(book, window, &mut || at_ns, |_, _, _| {
        let failure = super::super::activation::InventoryDispatchFailure {
            record: None,
            error: anyhow::anyhow!("short DISCOVERY record"),
            dispatched: 0,
        };
        (Err(failure), true, None)
    });
    assert!(batch.failure.is_some());
}

fn loss_at(book: &CaptureBook) -> u64 {
    match (book.custody(), book.lifecycle_loss()) {
        (ScopeCustody::PidUnproven { at_ns, .. } | ScopeCustody::PidLost { at_ns, .. }, None) => {
            at_ns
        }
        (ScopeCustody::System, Some(loss)) => loss.at_ns,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_read_carries_the_lifecycle_drain_horizon() {
    // C5.2 closure I-1: the last pass drains the ring at 1000; a record
    // reserved at 1010 is still pending at the clean terminal read at
    // 1020 and is dequeued only after stop. The read is capped at the
    // drain horizon, and the loss found later dates at or after it.
    let window = || ReadWindow::new(1, Instant::now()).unwrap();
    for scope in [Some(40), None] {
        let mut book = CaptureBook::new(
            budget(8),
            8,
            scope.map(|pid| ScopeIncarnation {
                pid,
                start_time: None,
            }),
            50,
        );
        let batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window());
        assert_eq!(batch.lifecycle_proven_ns, 50, "no producer before creation");
        drained_service(&mut book, 1000);
        let terminal = read_witnesses_from(None, &mut book, CapturePhase::Retired, window());
        assert_eq!(terminal.lifecycle_proven_ns, 1000);
        failed_service(&mut book, 1040);
        assert!(loss_at(&book) >= terminal.lifecycle_proven_ns);
    }
}

#[test]
fn a_book_keeps_the_earliest_loss_instant() {
    // C5.2 closure I-1(b), L-2: a later-found loss dated earlier wins, and a
    // lost custody never hides an earlier-dated unproven one (probe B):
    // drained at 60, held poll at 200, an undecodable record at 220, then
    // the target exits.
    let mut book = book_with_a_pending_bad_record(Some(40));
    book.absorb_poll(CustodyPoll::Held, 200);
    failed_service(&mut book, 220);
    book.absorb_poll(CustodyPoll::Lost("the PID target exited".into()), 250);
    assert!(
        matches!(book.custody(), ScopeCustody::PidLost { at_ns: 60, ref reason } if reason.contains("exited")),
        "{:?}",
        book.custody()
    );
    let mut book = test_book(8, 8, Some(40));
    book.mark_unproven(150, "an exec of the PID target was observed".into());
    book.mark_unproven(120, "a lifecycle record was lost".into());
    book.mark_unproven(130, "later".into());
    assert!(matches!(
        book.custody(),
        ScopeCustody::PidUnproven { at_ns: 120, ref reason } if reason.contains("record was lost")
    ));
    // Probe A: a ring-loss rise and a malformed rise in one observation
    // date at the earlier of the two (the malformed record's floor).
    for scope in [Some(40), None] {
        let mut book = book_with_a_pending_bad_record(scope);
        book.observe_lifecycle(&CaptureHealth {
            discovery_counters: Some([3, 0, 0, 0, 0]),
            malformed_discovery: 1,
            ..CaptureHealth::default()
        });
        assert_eq!(loss_at(&book), 60, "{scope:?}");
    }
}

#[test]
fn only_a_complete_drain_moves_the_undatable_floor_and_from_its_start() {
    // C5.2 closure M-1: a quantum that stops at its bound, its deadline, or
    // a busy head leaves records in the ring, so it proves nothing.
    use super::super::activation::InventoryDiscoveryService;
    let window = ReadWindow::new(8, Instant::now() + Duration::from_secs(5)).unwrap();
    let partials: [(InventoryDiscoveryService, bool); 3] = [
        (
            InventoryDiscoveryService {
                record_bound_reached: true,
                ..InventoryDiscoveryService::default()
            },
            false,
        ),
        (
            InventoryDiscoveryService {
                deadline_reached: true,
                ..InventoryDiscoveryService::default()
            },
            false,
        ),
        (InventoryDiscoveryService::default(), true),
    ];
    for (service, head_pending) in partials {
        let mut book = book_with_a_pending_bad_record(Some(40));
        let batch = service_with_clock(&mut book, window, &mut || 150, |_, _, _| {
            (Ok(service), head_pending, None)
        });
        assert!(!batch.drained());
        failed_service(&mut book, 220);
        assert_eq!(loss_at(&book), 60, "a partial quantum moved the floor");
    }
    // A drain that runs from 300 to 340 proves records before 300 only.
    let mut book = book_with_a_pending_bad_record(Some(40));
    let clock = std::cell::Cell::new(300);
    let batch = service_with_clock(
        &mut book,
        window,
        &mut || {
            let now = clock.get();
            clock.set(now + 40);
            now
        },
        |_, _, _| (Ok(InventoryDiscoveryService::default()), false, None),
    );
    assert!(batch.drained() && batch.finished_ns == 340);
    failed_service(&mut book, 400);
    assert_eq!(loss_at(&book), 300);
}

#[test]
fn a_clock_failure_never_becomes_the_undatable_floor() {
    // C5.2 closure L-1: CLOCK_MONOTONIC failure stamps u64::MAX, safe for a
    // read stamp but not for a floor.
    let mut book = book_with_a_pending_bad_record(Some(40));
    drained_service(&mut book, u64::MAX);
    failed_service(&mut book, 220);
    assert_eq!(loss_at(&book), 60);
    let mut book = CaptureBook::new(
        budget(8),
        8,
        Some(ScopeIncarnation {
            pid: 40,
            start_time: None,
        }),
        u64::MAX,
    );
    failed_service(&mut book, 220);
    assert_eq!(loss_at(&book), 0, "an unstamped creation proves no drain");
}

// ---- C5.11: uprobe-multi attach groups -----------------------------------

#[test]
fn a_multi_extend_attaches_one_group_per_object_after_publishing_every_member() {
    let mut fixture = SetFixture::new(64);
    let _ = fixture.pass("a.so", 3);
    let _ = fixture.pass("b.so", 2);
    let mut both = TargetDelta {
        endpoints: fixture.set.endpoints().copied().collect(),
        objects: vec![],
        info_revoked: vec![],
    };
    assert_eq!(delta_ids(&both), [0, 1, 2, 3, 4]);
    let mut harness = Harness::multi(64, None);
    let receipt = harness.extend(std::mem::take(&mut both), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2, 3, 4]);
    assert!(receipt.failed.is_empty() && receipt.deferred.endpoints.is_empty());
    assert_eq!(
        harness.group_ops(),
        [
            ("p11_usage_entry_lp64", vec![0, 1, 2]),
            ("p11_usage_entry_lp64", vec![3, 4])
        ],
        "one link per (object, program)"
    );
    assert!(harness.attached_ops().is_empty(), "no Singles attach");
    // Every member's binding is published before its group's link exists.
    let ops = harness.ops();
    for (position, op) in ops.iter().enumerate() {
        if let Op::Group(_, members) = op {
            for id in members {
                let publish = ops
                    .iter()
                    .position(|op| matches!(op, Op::Publish(endpoint, _) if endpoint == id))
                    .unwrap();
                assert!(publish < position, "member {id} published after its group");
            }
        }
    }
    assert_eq!(harness.links.len(), 2);
    assert_eq!(receipt.groups.len(), 2);
    assert_eq!(receipt.groups[0].members.len(), 3);
    assert_eq!(receipt.groups[1].links, 1);
    // A group's members share one attach instant, stamped after its checks.
    assert_eq!(receipt.attached[0].at_ns, receipt.attached[2].at_ns);
    assert!(receipt.attached[2].at_ns < receipt.attached[3].at_ns);
    harness.assert_group_invariants();
}

#[test]
fn a_later_multi_extend_adds_a_new_group_and_never_touches_an_existing_one() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 3);
    let mut harness = Harness::multi(64, None);
    let receipt = harness.extend(first.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    let live_before = harness.io.log.lock().unwrap().live;
    let ops_before = harness.ops().len();

    // The next pass re-presents A and adds B: only B forms a group.
    let second = fixture.pass("b.so", 2);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4]);
    assert_eq!(
        receipt.known.iter().map(|id| id.0).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    // The old group's link was neither closed nor recreated: one more link
    // only, and the IO saw exactly one new group (B's), nothing for A.
    assert_eq!(harness.io.log.lock().unwrap().live, live_before + 1);
    assert_eq!(
        harness.ops()[ops_before..]
            .iter()
            .filter(|op| matches!(op, Op::Group(..)))
            .cloned()
            .collect::<Vec<_>>(),
        [Op::Group("p11_usage_entry_lp64", vec![3, 4])]
    );
    assert_eq!(harness.book.groups.len(), 2);
    assert_eq!(
        harness.book.groups[0]
            .members
            .iter()
            .map(|id| id.0)
            .collect::<Vec<_>>(),
        [0, 1, 2],
        "the first group's members are unchanged"
    );
    harness.assert_group_invariants();

    // A resubmission of everything forms no group at all.
    let all = TargetDelta {
        endpoints: fixture.set.endpoints().copied().collect(),
        objects: vec![],
        info_revoked: vec![],
    };
    let receipt = harness.extend(all, &fixture.set);
    assert!(receipt.attached.is_empty() && receipt.groups.is_empty());
    assert_eq!(harness.group_ops().len(), 2);
    harness.assert_group_invariants();
}

#[test]
fn a_kernel_refused_site_fails_alone_and_its_siblings_stay_in_one_group() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::multi(64, None);
    harness.io.refuse.insert(1);
    let receipt = harness.extend(delta.clone(), &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 2, 3, 4]);
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(1, false)]);
    assert!(receipt.failed[0].reason.contains("in group 0"));
    assert_eq!(
        harness.book.groups[0]
            .members
            .iter()
            .map(|id| id.0)
            .collect::<Vec<_>>(),
        [0, 2, 3, 4]
    );
    // The refused endpoint is never retried.
    harness.io.refuse.clear();
    let again = harness.extend(delta, &fixture.set);
    assert!(again.attached.is_empty() && again.groups.is_empty());
    harness.assert_group_invariants();
}

#[test]
fn a_post_attach_failure_fails_every_member_and_keeps_the_group_link() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 3);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, None);
    // The group link of A carries its first member, 0.
    harness.io.poison.insert(0);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4], "B's group is unaffected");
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(0, true), (1, true), (2, true)]);
    // The link stays in custody under its group (closed whole at stop).
    assert_eq!(harness.links.len(), 2);
    assert_eq!(harness.io.log.lock().unwrap().live, 2);
    assert!(harness.book.attached.iter().all(|id| *id >= 3));
}

#[test]
fn fd_exhaustion_defers_the_group_and_the_rest_published_for_an_attach_only_retry() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 2);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, None);
    harness.io.emfile.insert(0);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend(both, &fixture.set);
    assert!(receipt.fd_exhausted);
    assert!(receipt.attached.is_empty() && receipt.failed.is_empty());
    let mut deferred = delta_ids(&receipt.deferred);
    deferred.sort_unstable();
    assert_eq!(deferred, [0, 1, 2, 3]);
    assert!(harness.links.is_empty());
    let publishes = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    assert_eq!(publishes, 4);
    // The retry attaches without republishing.
    harness.io.emfile.clear();
    let receipt = harness.extend(receipt.deferred, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2, 3]);
    let republished = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    assert_eq!(republished, 4, "a published entry retries its attach only");
    harness.assert_group_invariants();
}

/// The attach set with a fixed mapper count for every object: what
/// discovery would report for a provider mapped by `mappers` processes.
struct Mapped<'a> {
    set: &'a InventoryAttachSet,
    mappers: MapperEstimate,
}

impl CaptureTargets for Mapped<'_> {
    fn target(&self, object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        self.set.target(object)
    }

    fn mappers(&self, _object: AttachObjectId) -> MapperEstimate {
        self.mappers
    }
}

fn long_window(n: u64) -> ExtendWindow {
    ExtendWindow::new(n as usize, Instant::now() + Duration::from_secs(30)).unwrap()
}

fn group_sizes(harness: &Harness) -> Vec<usize> {
    harness
        .group_ops()
        .iter()
        .map(|(_, members)| members.len())
        .collect()
}

/// Review M1 (controller ruling): link sizes come from the cost model and
/// the mapper count first, then from the measured per-site cost.
#[test]
fn the_link_size_keeps_whole_tables_for_few_mappers_and_fits_the_target_for_many() {
    let target = MULTI_LINK_TARGET.as_nanos() as u64;
    // Few or unknown mappers: a whole v2.40 / v3.0 table in one link.
    assert_eq!(
        multi_link_sites(MapperEstimate::Unknown, None),
        MULTI_LINK_MAX_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::System(1), None),
        MULTI_LINK_MAX_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::System(50), None),
        MULTI_LINK_MAX_SITES
    );
    // 500 mappers: the estimate fits the 200 ms target.
    let sites = multi_link_sites(MapperEstimate::System(500), None);
    let per_site = MULTI_LINK_SITE_BASE_NS + 500 * MULTI_LINK_SITE_PER_MAPPER_NS;
    assert!(
        sites < MULTI_LINK_MAX_SITES && sites as u64 * per_site <= target,
        "{sites}"
    );
    assert!(
        (sites as u64 + 1) * per_site > target,
        "the largest that fits: {sites}"
    );
    // Clamps at both ends.
    assert_eq!(
        multi_link_sites(MapperEstimate::System(1_000_000), None),
        MULTI_LINK_MIN_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::Unknown, Some(u64::MAX)),
        MULTI_LINK_MIN_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::Unknown, Some(0)),
        MULTI_LINK_MAX_SITES
    );
    // The measured cost overrides the estimate both ways.
    assert_eq!(
        multi_link_sites(MapperEstimate::System(500), Some(1_000)),
        MULTI_LINK_MAX_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::System(1), Some(10_000_000)),
        20
    );
    // Review R4: a scope-limited view starts conservatively, whatever a
    // count would say, and only a measurement grows it.
    assert_eq!(
        multi_link_sites(MapperEstimate::ScopeLimited, None),
        MULTI_LINK_SCOPE_LIMITED_SITES
    );
    assert_eq!(
        multi_link_sites(MapperEstimate::ScopeLimited, Some(1_000)),
        MULTI_LINK_MAX_SITES
    );
}

/// Review M1: with few mappers an (object, program) group attaches in
/// links of the maximum size, the remainder in a last one.
#[test]
fn a_large_object_with_few_mappers_attaches_in_maximum_size_links() {
    let n = (MULTI_LINK_MAX_SITES + 54) as u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::System(1),
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(group_sizes(&harness), [MULTI_LINK_MAX_SITES, 54]);
    assert_eq!(receipt.groups.len(), 2);
    harness.assert_group_invariants();
}

/// Review M1: the first link of a provider mapped by 500 processes is
/// sized from the estimate; the next ones from what the first measured
/// (here cheap, so they grow to the maximum).
#[test]
fn a_cheap_measured_link_grows_the_next_links_of_that_object() {
    let n = 150u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::System(500),
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    let first = multi_link_sites(MapperEstimate::System(500), None);
    assert_eq!(
        group_sizes(&harness),
        [
            first,
            MULTI_LINK_MAX_SITES,
            n as usize - first - MULTI_LINK_MAX_SITES
        ]
    );
    harness.assert_group_invariants();
}

/// Review R4: under a scope-limited discovery view (`--pid`) the first
/// link of an object starts at the conservative size and the measured cost
/// grows the next ones to the maximum.
#[test]
fn a_scope_limited_view_starts_small_and_grows_from_what_it_measured() {
    let n = 150u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::ScopeLimited,
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(
        group_sizes(&harness),
        [
            MULTI_LINK_SCOPE_LIMITED_SITES,
            MULTI_LINK_MAX_SITES,
            n as usize - MULTI_LINK_SCOPE_LIMITED_SITES - MULTI_LINK_MAX_SITES
        ]
    );
    harness.assert_group_invariants();
}

/// Review R3: the attach set's own mapper counts reach the link size (the
/// production `CaptureTargets`, not a test double).
#[test]
fn the_attach_sets_noted_mappers_size_the_first_link() {
    let n = 150u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let key = fixture
        .set
        .target(delta.endpoints[0].object)
        .unwrap()
        .object_key();
    fixture.set.note_mappers(true, [(&key, 500)]);
    let mut harness = Harness::multi(n, None);
    let receipt = harness.extend_with_custody(delta, &fixture.set, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    let first = multi_link_sites(MapperEstimate::System(500), None);
    assert!(first < MULTI_LINK_MAX_SITES, "{first}");
    assert_eq!(group_sizes(&harness)[0], first);
    harness.assert_group_invariants();
}

/// Review M1: an expensive measured link shrinks the next one.
#[test]
fn an_expensive_measured_link_shrinks_the_next_link_of_that_object() {
    let n = 200u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    harness.io.site_delay = Duration::from_millis(3);
    let source = Mapped {
        set: &fixture.set,
        mappers: MapperEstimate::System(1),
    };
    let receipt = harness.extend_with_custody(delta, &source, long_window(n), &mut || Ok(()));
    assert_eq!(receipt.attached.len(), n as usize);
    let sizes = group_sizes(&harness);
    assert_eq!(sizes[0], MULTI_LINK_MAX_SITES);
    // About 3 ms per site measured: 200 ms fits at most 66.
    assert!((40..=66).contains(&sizes[1]), "{sizes:?}");
    harness.assert_group_invariants();
}

/// Review M1: the extend deadline is checked between links, so a slow
/// registration overshoots the window by one link at most; the rest
/// stays published-unattached and retries its attach only.
#[test]
fn the_extend_deadline_stops_between_links() {
    let n = (3 * MULTI_LINK_MAX_SITES) as u64;
    let mut fixture = SetFixture::new(n);
    let delta = fixture.pass("a.so", n);
    let mut harness = Harness::multi(n, None);
    harness.io.group_delay = Duration::from_millis(80);
    let window = ExtendWindow::new(n as usize, Instant::now() + Duration::from_millis(50)).unwrap();
    let receipt = harness.extend_with_custody(delta, &fixture.set, window, &mut || Ok(()));
    assert_eq!(receipt.attached.len(), MULTI_LINK_MAX_SITES);
    assert_eq!(receipt.deferred.endpoints.len(), 2 * MULTI_LINK_MAX_SITES);
    harness.io.group_delay = Duration::ZERO;
    let publishes_before = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    let receipt = harness.extend(receipt.deferred, &fixture.set);
    assert_eq!(receipt.attached.len(), 2 * MULTI_LINK_MAX_SITES);
    let publishes_after = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Publish(..)))
        .count();
    assert_eq!(publishes_before, publishes_after, "a retry attaches only");
    harness.assert_group_invariants();
}

/// Review I1: an entry submitted twice in one delta, its first copy
/// admitted and its second past the window break, is attached once and
/// never also deferred.
#[test]
fn a_duplicate_past_the_window_break_is_known_not_deferred() {
    let mut fixture = SetFixture::new(64);
    let mut delta = fixture.pass("a.so", 4);
    let first = delta.endpoints[0];
    delta.endpoints.push(first);
    let mut harness = Harness::multi(64, None);
    // The window breaks at entry 3; the rest is [3, 0].
    let window = ExtendWindow::new(3, Instant::now() + Duration::from_secs(30)).unwrap();
    let receipt = harness.extend_with_custody(delta, &fixture.set, window, &mut || Ok(()));
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(delta_ids(&receipt.deferred), [3]);
    assert_eq!(receipt.known.iter().map(|id| id.0).collect::<Vec<_>>(), [0]);
    harness.assert_group_invariants();
}

/// Review L1: an EMFILE halt after a bisect leaf already linked closes that
/// leaf and counts it; nothing reaches custody and the members defer.
#[test]
fn a_halt_after_a_linked_leaf_counts_the_closed_leaf_and_defers_the_group() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 4);
    let mut harness = Harness::multi(64, None);
    harness.io.refuse.insert(0);
    harness.io.emfile.insert(3);
    harness.io.leaves_before_halt = 1;
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.fd_exhausted);
    assert_eq!(receipt.halt_closed_links, 1);
    assert!(receipt.attached.is_empty() && receipt.failed.is_empty());
    let mut deferred = delta_ids(&receipt.deferred);
    deferred.sort_unstable();
    assert_eq!(deferred, [0, 1, 2, 3]);
    assert!(harness.links.is_empty(), "no halted leaf reached custody");
    assert_eq!(
        harness.io.log.lock().unwrap().live,
        0,
        "the leaf was closed"
    );
    assert!(harness.book.groups.is_empty());
    assert!(
        harness.book.link_ns_per_site.is_empty(),
        "a halted attach measures no per-site cost"
    );
    harness.assert_group_invariants();
}

/// Review R3: an unsupported-kernel halt after a bisect leaf already
/// linked counts the closed leaf too, fails the members, and records no
/// per-site cost.
#[test]
fn an_unsupported_halt_after_a_linked_leaf_counts_the_closed_leaf() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 3);
    let mut harness = Harness::multi(64, None);
    harness.io.unsupported = true;
    harness.io.leaves_before_halt = 2;
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.halt_closed_links, 2);
    assert_eq!(receipt.failed.len(), 3);
    assert!(receipt.attached.is_empty() && !receipt.fd_exhausted);
    assert!(harness.links.is_empty(), "no halted leaf reached custody");
    assert_eq!(harness.io.log.lock().unwrap().live, 0, "the leaves closed");
    assert!(harness.book.link_ns_per_site.is_empty());
}

/// Review R3: the measured per-site cost sizes only the object that
/// measured it: an expensive first object never shrinks the first link of
/// a cheap one.
#[test]
fn an_expensive_object_does_not_shrink_another_objects_links() {
    let n = MULTI_LINK_MAX_SITES as u64;
    let mut fixture = SetFixture::new(4 * n);
    let mut harness = Harness::multi(4 * n, None);
    // a.so's sites cost 3 ms each: alone, 200 ms would fit 66 per link.
    harness.io.site_delay = Duration::from_millis(3);
    harness.io.slow = (0..n as u32).collect();
    let a = fixture.pass("a.so", n);
    let receipt = harness.extend(a, &fixture.set);
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(group_sizes(&harness), [MULTI_LINK_MAX_SITES]);
    // b.so arrives in a later pass, a whole table of cheap sites.
    let b = fixture.pass("b.so", n);
    assert_eq!(b.endpoints.len(), n as usize);
    let receipt = harness.extend(b, &fixture.set);
    assert_eq!(receipt.attached.len(), n as usize);
    assert_eq!(
        group_sizes(&harness),
        [MULTI_LINK_MAX_SITES, MULTI_LINK_MAX_SITES],
        "b.so keeps whole-table links"
    );
    assert_eq!(
        harness.book.link_ns_per_site.len(),
        2,
        "one cost per object"
    );
    harness.assert_group_invariants();
}

#[test]
fn a_kernel_refusing_multi_after_preparation_fails_the_group_without_fallback() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 2);
    let mut harness = Harness::multi(64, None);
    harness.io.unsupported = true;
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.attached.is_empty());
    assert_eq!(receipt.failed.len(), 2);
    assert!(
        receipt.failed[0]
            .reason
            .contains("uprobe-multi refused by the running kernel"),
        "{:?}",
        receipt.failed
    );
    assert!(harness.attached_ops().is_empty(), "never a Singles attach");
    assert!(harness.links.is_empty());
}

#[test]
fn pid_custody_lost_after_a_group_fails_its_members_and_defers_later_groups() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 2);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, Some(42));
    let mut both = first;
    both.append(second);
    let mut checks = 0;
    let receipt = harness.extend_with_custody(both, &fixture.set, wide(), &mut || {
        checks += 1;
        Err("the PID target exited".into())
    });
    assert_eq!(checks, 1, "custody is checked after the first group");
    assert!(receipt.attached.is_empty());
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(0, true), (1, true)]);
    assert_eq!(delta_ids(&receipt.deferred), [2, 3]);
    assert!(harness.book.custody_lost.is_some());
    assert_eq!(harness.group_ops().len(), 1);
}

/// Review I2: a group whose every site the kernel refused (a target that
/// died since the extend's custody check refuses with ESRCH) re-checks
/// custody and names its loss, then defers the later groups.
#[test]
fn an_all_refused_group_names_lost_custody_and_defers_later_groups() {
    let mut fixture = SetFixture::new(64);
    let first = fixture.pass("a.so", 2);
    let second = fixture.pass("b.so", 2);
    let mut harness = Harness::multi(64, Some(42));
    harness.io.refuse.extend([0, 1]);
    let mut both = first;
    both.append(second);
    let receipt = harness.extend_with_custody(both, &fixture.set, wide(), &mut || {
        Err("the PID target exited".into())
    });
    assert!(receipt.attached.is_empty());
    let failed: Vec<(u32, bool)> = receipt
        .failed
        .iter()
        .map(|failure| (failure.id.0, failure.link_retained))
        .collect();
    assert_eq!(failed, [(0, false), (1, false)]);
    assert!(
        receipt
            .failed
            .iter()
            .all(|failure| failure.reason.contains("PID custody lost before group")),
        "{:?}",
        receipt.failed
    );
    assert_eq!(delta_ids(&receipt.deferred), [2, 3]);
    assert!(harness.book.custody_lost.is_some());
    harness.assert_group_invariants();
}

#[test]
fn a_multi_extend_honours_the_window_and_defers_the_rest_unpublished() {
    let mut fixture = SetFixture::new(64);
    let delta = fixture.pass("a.so", 5);
    let mut harness = Harness::multi(64, None);
    let window = ExtendWindow::new(3, Instant::now() + Duration::from_secs(30)).unwrap();
    let receipt = harness.extend_with_custody(delta, &fixture.set, window, &mut || Ok(()));
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(delta_ids(&receipt.deferred), [3, 4]);
    let receipt = harness.extend(receipt.deferred, &fixture.set);
    assert_eq!(ids(&receipt.attached), [3, 4]);
    assert_eq!(
        harness.group_ops(),
        [
            ("p11_usage_entry_lp64", vec![0, 1, 2]),
            ("p11_usage_entry_lp64", vec![3, 4])
        ]
    );
    // The same object's later entries form a second group: the first
    // group's record is neither grown nor reused (groups are immutable).
    let groups: Vec<(u32, Vec<u32>)> = harness
        .book
        .groups
        .iter()
        .map(|group| (group.serial, group.members.iter().map(|id| id.0).collect()))
        .collect();
    assert_eq!(groups, [(0, vec![0, 1, 2]), (1, vec![3, 4])]);
    harness.assert_group_invariants();
}

#[test]
fn the_multi_fd_preflight_needs_the_group_bound_not_n() {
    // Entry links + 2 roots + DISCOVERY + reserve on every build;
    // the optional INFO ring and the info returns stay excluded
    // (their opens/attaches are soft probes).
    for n in [4096, 8192] {
        let singles = n + 3 + FD_RESERVE;
        let multi = MULTI_LINK_BOUND + 3 + FD_RESERVE;
        assert!(fd_preflight(AttachBackend::Singles, n, singles, 0).is_ok());
        assert!(fd_preflight(AttachBackend::Singles, n, singles - 1, 0).is_err());
        assert!(fd_preflight(AttachBackend::Multi, n, singles - 1, 0).is_ok());
        assert!(fd_preflight(AttachBackend::Multi, n, multi, 0).is_ok());
        let refused = fd_preflight(AttachBackend::Multi, n, multi - 1, 0).unwrap_err();
        assert!(refused.detail.contains("attach-group links"), "{refused}");
        assert_eq!(entry_link_bound(AttachBackend::Singles, n), n);
        // The reserve is FREE descriptors: existing descriptors count too.
        for backend in [AttachBackend::Singles, AttachBackend::Multi] {
            let needed = if backend == AttachBackend::Singles {
                singles
            } else {
                multi
            };
            assert!(fd_preflight(backend, n, needed + 10, 10).is_ok());
            assert!(fd_preflight(backend, n, needed + 10, 11).is_err());
        }
        if n == 8192 {
            assert_eq!(
                (singles, multi),
                (8192 + 3 + FD_RESERVE, MULTI_LINK_BOUND + 3 + FD_RESERVE)
            );
        }
    }
    // A small N bounds Multi too.
    assert_eq!(entry_link_bound(AttachBackend::Multi, 16), 16);
}

/// Review R1: the loaded-host mode of the I3a cells asserts through this
/// seam, so it must reflect the consumer: reported ring loss marks
/// lifecycle loss naming the count; no loss marks nothing.
#[test]
fn the_system_book_seam_demotes_exactly_on_reported_ring_loss() {
    let health = |ring_loss| super::super::activation::InventoryHealthSnapshot {
        discovery_counters: Some([ring_loss, 0, 0, 0, 0]),
        ..Default::default()
    };
    let demoted = system_book_lifecycle_loss(health(7), 0, 0).expect("ring loss demotes");
    assert!(demoted.contains("0 -> 7"), "{demoted}");
    assert_eq!(system_book_lifecycle_loss(health(0), 0, 0), None);
    let unread = super::super::activation::InventoryHealthSnapshot::default();
    assert_eq!(system_book_lifecycle_loss(unread, 0, 0), None);
}

/// Review R1: every consumer applies one ring-loss rule.
#[test]
fn ring_loss_rises_only_above_what_was_seen() {
    assert_eq!(ring_loss_rose(0, Some([3, 0, 0, 0, 0])), Some(3));
    assert_eq!(ring_loss_rose(3, Some([3, 9, 9, 9, 9])), None);
    assert_eq!(ring_loss_rose(3, Some([4, 0, 0, 0, 0])), Some(4));
    assert_eq!(ring_loss_rose(0, None), None);
}

// ---- 2-C3: the count-refresh reader ----

/// Witnesses every row in `rows` (all valid: endpoint 0 of object 0), so
/// each seeds its count baseline, and returns the cursor.
fn witnessed(rows: &mut FakeRows, pair_limit: usize) -> CallerUseCursor {
    let mut cursor = CallerUseCursor::new(pair_limit);
    let read = cursor.read_with(
        rows,
        1_000,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert!(read.sweep_completed, "the seeding sweep must complete");
    assert!(read.faults.is_empty(), "the seeding rows must be valid");
    cursor
}

fn set_count(rows: &mut FakeRows, cookie: u64, count: u64) {
    let (_, value) = rows
        .rows
        .get_mut(&super::super::callers::row_key(&key(cookie, 0)))
        .unwrap();
    value.as_mut().unwrap().entry_count = count;
}

fn updates_of(read: &super::super::callers::CallerCountsRead) -> Vec<(u64, u64)> {
    read.updates
        .iter()
        .map(|(key, value)| (key.image.task_cookie, value.entry_count))
        .collect()
}

#[test]
fn terminal_refresh_restarts_the_traversal_after_stop() {
    // P1-4: the terminal refresh is a generation begun after the
    // retirement boundary: rows the pre-stop sweep already visited are
    // re-read, so a prefix that advanced before stop reports its rise —
    // while count baselines survive the restart (an unchanged row stays
    // silent, a lowered one is still integrity against its baseline).
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(
        key(3, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = witnessed(&mut rows, 64);
    let window = Instant::now() + Duration::from_secs(5);
    // The pre-stop sweep reads the prefix (row 1), then stops mid-sweep.
    let prefix = cursor.refresh_with(&mut rows, 1, window);
    assert!(!prefix.sweep_completed);
    assert!(prefix.updates.is_empty());
    // Before stop, row 1 advances and row 3 lowers.
    set_count(&mut rows, 1, 9);
    set_count(&mut rows, 3, 2);
    // Stop restarts the traversal (what `begin_stop` does): the next
    // sweep re-reads from the map's beginning, against kept baselines.
    cursor.restart_refresh_traversal();
    let mut updates = Vec::new();
    let mut gaps = Vec::new();
    loop {
        let read = cursor.refresh_with(&mut rows, 100, window);
        updates.extend(updates_of(&read));
        gaps.extend(
            read.gaps
                .iter()
                .map(|(key, _, fault)| (key.image.task_cookie, fault.clone())),
        );
        if read.sweep_completed {
            break;
        }
    }
    assert!(
        updates.contains(&(1, 9)),
        "the terminal sweep re-reads the stopped prefix: {updates:?}"
    );
    assert!(
        !updates.iter().any(|(cookie, _)| *cookie == 2),
        "the unchanged row stays silent: {updates:?}"
    );
    assert_eq!(
        gaps,
        [(
            3,
            CallerRowFault::CountDecrease {
                before: 3,
                after: 2
            }
        )],
        "the lowered row is integrity against its kept baseline: {gaps:?}"
    );
}

#[test]
fn terminal_refresh_restarts_the_per_key_traversal_after_stop() {
    // The per-key twin of the batch restart above: the same prefix
    // re-read against kept baselines through the key cursor.
    let mut rows = FakeRows {
        batch_supported: false,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(
        key(3, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = witnessed(&mut rows, 64);
    let window = Instant::now() + Duration::from_secs(5);
    let prefix = cursor.refresh_with(&mut rows, 1, window);
    assert!(!prefix.sweep_completed);
    assert!(prefix.updates.is_empty());
    set_count(&mut rows, 1, 9);
    set_count(&mut rows, 3, 2);
    cursor.restart_refresh_traversal();
    let mut updates = Vec::new();
    let mut gaps = Vec::new();
    loop {
        let read = cursor.refresh_with(&mut rows, 100, window);
        updates.extend(updates_of(&read));
        gaps.extend(
            read.gaps
                .iter()
                .map(|(key, _, fault)| (key.image.task_cookie, fault.clone())),
        );
        if read.sweep_completed {
            break;
        }
    }
    assert!(
        updates.contains(&(1, 9)),
        "the terminal sweep re-reads the stopped prefix: {updates:?}"
    );
    assert!(
        !updates.iter().any(|(cookie, _)| *cookie == 2),
        "the unchanged row stays silent: {updates:?}"
    );
    assert_eq!(
        gaps,
        [(
            3,
            CallerRowFault::CountDecrease {
                before: 3,
                after: 2
            }
        )],
        "the lowered row is integrity against its kept baseline: {gaps:?}"
    );
}

// The terminal witness restarts its traversal at stop: a key inserted
// behind the pre-stop cursor is enrolled by the post-stop generation.
// Simulates the pre-stop allowance ending after cookie 2, with `late`
// first appearing before retirement and cookie 3 as the known tail.
fn terminal_late_prefix(batch_supported: bool, late: u64) {
    use crate::inventory_capture::{TerminalRefreshStep, terminal_refresh_step};
    let mut rows = FakeRows {
        batch_supported,
        ..Default::default()
    };
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(key(3, 0), Some(value(41, 0)));
    let mut cursor = CallerUseCursor::new(8);
    let deadline = Instant::now() + Duration::from_secs(5);
    let prefix = cursor.read_with(&mut rows, 1, deadline, 8, |_| Some(0), |_, _| None);
    assert!(prefix.row_bound_reached && !prefix.sweep_completed);
    assert_eq!(prefix.rows.len(), 1);
    assert_eq!(prefix.rows[0].0.image.task_cookie, 2);
    assert!(prefix.faults.is_empty() && prefix.read_failures.is_empty());
    let _ = cursor.refresh_with(&mut rows, 1, deadline);
    rows.insert(key(late, 0), Some(value(42, 0)));
    // The cursor operation at begin_stop(), then the read/refresh pair.
    cursor.restart_terminal_traversals();
    let tail = cursor.read_with(&mut rows, 8, deadline, 8, |_| Some(0), |_, _| None);
    let refreshed = cursor.refresh_with(&mut rows, 8, deadline);
    assert!(tail.sweep_completed && tail.read_failures.is_empty() && tail.faults.is_empty());
    assert!(refreshed.read_failures.is_empty() && refreshed.gaps.is_empty());
    assert_eq!(refreshed.visited, 3);
    let tail_cookies: Vec<u64> = tail
        .rows
        .iter()
        .map(|(key, _)| key.image.task_cookie)
        .collect();
    assert!(
        tail_cookies.contains(&late),
        "the restarted witness enrolls the late key {late}: {tail_cookies:?}"
    );
    assert_eq!(
        cursor.occupancy(),
        3,
        "the terminal pass enrolls all three rows"
    );
    let witness_exact = tail.sweep_completed && !tail.sweep_gaps;
    let refresh_exact = refreshed.sweep_completed && !refreshed.sweep_gaps;
    assert!(witness_exact && refresh_exact);
    let step = terminal_refresh_step(witness_exact && refresh_exact, false, false);
    assert_eq!(
        step,
        TerminalRefreshStep::FinishExact,
        "both exact sweeps finish exact"
    );
}

#[test]
fn terminal_witness_enrolls_a_late_suffix_in_both_refresh_modes() {
    terminal_late_prefix(false, 4);
    terminal_late_prefix(true, 4);
}

#[test]
fn terminal_witness_restarts_the_traversal_after_stop_per_key() {
    terminal_late_prefix(false, 1);
}

#[test]
fn terminal_witness_restarts_the_traversal_after_stop_batch() {
    terminal_late_prefix(true, 1);
}

#[test]
fn terminal_witness_restart_clears_prior_gaps() {
    // A pre-stop sweep that hit a lookup failure latches gaps; the
    // restart clears them, so the post-stop generation reports only
    // its own gaps, never the abandoned sweep's.
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.unreadable.insert(1);
    let mut cursor = CallerUseCursor::new(8);
    let deadline = Instant::now() + Duration::from_secs(5);
    let prefix = cursor.read_with(&mut rows, 1, deadline, 8, |_| Some(0), |_, _| None);
    assert!(prefix.row_bound_reached && !prefix.sweep_completed);
    assert!(
        !prefix.read_failures.is_empty(),
        "the prefix hits the unreadable row"
    );
    cursor.restart_witness_traversal();
    rows.unreadable.clear();
    let tail = cursor.read_with(&mut rows, 100, deadline, 8, |_| Some(0), |_, _| None);
    assert!(tail.sweep_completed);
    assert!(
        !tail.sweep_gaps,
        "the restarted sweep reports only its own gaps"
    );
    assert!(tail.read_failures.is_empty());
}

// The production stop entry restarts both traversals: a cursor left
// mid-sweep over scripted rows is wrapped in a real `InventoryCapture`,
// `begin_stop` runs (the restart executes before the state split, so the
// unactivated shape suffices and no BPF loads), a late prefix key and a
// pre-stop count advance land, and the post-stop read through the
// retiring capture's cursor must enroll the late key and re-read the
// prefix. Fails if either restart is removed from `begin_stop`.
fn through_begin_stop_restarts_both_traversals(batch_supported: bool) {
    let mut rows = FakeRows {
        batch_supported,
        ..Default::default()
    };
    rows.insert(key(2, 0), Some(value(40, 0)));
    rows.insert(key(3, 0), Some(value(40, 0)));
    let mut book = test_book(8, 8, None);
    let deadline = Instant::now() + Duration::from_secs(5);
    let prefix = book
        .cursor
        .read_with(&mut rows, 1, deadline, 4, |_| Some(0), |_, _| None);
    assert!(prefix.row_bound_reached && !prefix.sweep_completed);
    assert_eq!(prefix.rows.len(), 1);
    let _ = book.cursor.refresh_with(&mut rows, 1, deadline);
    set_count(&mut rows, 2, 9);
    rows.insert(key(1, 0), Some(value(40, 0)));
    let capture = InventoryCapture {
        state: CaptureState::Moving,
        book,
    };
    let mut retiring = capture.begin_stop();
    let tail =
        retiring
            .book
            .cursor
            .read_with(&mut rows, 100, deadline, 4, |_| Some(0), |_, _| None);
    let refreshed = retiring.book.cursor.refresh_with(&mut rows, 100, deadline);
    assert!(tail.sweep_completed, "the terminal witness completes");
    assert!(
        !tail.sweep_gaps,
        "the terminal witness has no gaps: {:?}",
        tail.sweep_gaps
    );
    let tail_cookies: Vec<u64> = tail
        .rows
        .iter()
        .map(|(key, _)| key.image.task_cookie)
        .collect();
    assert!(
        tail_cookies.contains(&1),
        "begin_stop restarts the witness traversal: {tail_cookies:?}"
    );
    assert_eq!(
        retiring.book.cursor.occupancy(),
        3,
        "all three rows enrolled after begin_stop"
    );
    assert!(
        refreshed.sweep_completed && !refreshed.sweep_gaps,
        "the terminal refresh completes gap-free"
    );
    assert_eq!(refreshed.visited, 3);
    assert!(
        updates_of(&refreshed).contains(&(2, 9)),
        "begin_stop restarts the refresh traversal: {:?}",
        updates_of(&refreshed)
    );
}

#[test]
fn begin_stop_restarts_both_traversals_per_key() {
    through_begin_stop_restarts_both_traversals(false);
}

#[test]
fn begin_stop_restarts_both_traversals_batch() {
    through_begin_stop_restarts_both_traversals(true);
}

#[test]
fn count_refresh_re_reads_seen_rows_in_order_across_quanta() {
    let mut rows = FakeRows::default();
    for cookie in 1..=4 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    // A first-sight count above one seeds the baseline: no advance, no report.
    rows.insert(
        key(5, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = witnessed(&mut rows, 64);
    for (cookie, count) in [(1, 10), (2, 20), (3, 30), (4, 40)] {
        set_count(&mut rows, cookie, count);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&first), [(1, 10), (2, 20)]);
    assert!(first.row_bound_reached && !first.sweep_completed);
    assert!(first.gaps.is_empty() && first.read_failures.is_empty());
    let second = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&second), [(3, 30), (4, 40)]);
    assert!(second.row_bound_reached && !second.sweep_completed);
    let third = cursor.refresh_with(&mut rows, 2, window);
    assert!(third.updates.is_empty(), "row 5 never advanced");
    assert!(!third.row_bound_reached);
    assert!(third.sweep_completed && !third.sweep_gaps);
    assert_eq!(cursor.refresh_sweeps_completed(), 1);
    // A quiet sweep reports nothing but still completes.
    let fourth = cursor.refresh_with(&mut rows, 100, window);
    assert!(fourth.updates.is_empty() && fourth.sweep_completed);
    assert_eq!(cursor.refresh_sweeps_completed(), 2);
}

#[test]
fn count_refresh_skips_new_and_faulted_rows() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(
        key(2, 0),
        Some(CallerObjectUse {
            flags: 3,
            ..value(40, 0)
        }),
    );
    let mut cursor = CallerUseCursor::new(64);
    let seed = cursor.read_with(
        &mut rows,
        100,
        Instant::now() + Duration::from_secs(5),
        4,
        |_| Some(0),
        |_, _| None,
    );
    assert_eq!(seed.rows.len(), 1);
    assert_eq!(seed.faults.len(), 1);
    // New since the witness sweep: never reported by the refresh.
    rows.insert(key(3, 0), Some(value(40, 0)));
    set_count(&mut rows, 1, 5);
    let read = cursor.refresh_with(&mut rows, 100, Instant::now() + Duration::from_secs(5));
    assert_eq!(updates_of(&read), [(1, 5)]);
    assert!(read.gaps.is_empty());
    assert!(read.sweep_completed);
}

#[test]
fn a_count_decrease_is_integrity_once_and_never_published() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    let window = Instant::now() + Duration::from_secs(5);
    set_count(&mut rows, 1, 9);
    let up = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&up), [(1, 9)]);
    // A decrease is an integrity gap, never an update.
    set_count(&mut rows, 1, 4);
    let down = cursor.refresh_with(&mut rows, 100, window);
    assert!(down.updates.is_empty(), "a decrease is never published");
    assert_eq!(down.gaps.len(), 1);
    let (gap_key, gap_value, fault) = &down.gaps[0];
    assert_eq!(gap_key.image.task_cookie, 1);
    assert_eq!(gap_value.unwrap().entry_count, 4);
    assert_eq!(
        fault,
        &CallerRowFault::CountDecrease {
            before: 9,
            after: 4
        }
    );
    // The gap stands: rereading the same low count reports nothing new...
    let again = cursor.refresh_with(&mut rows, 100, window);
    assert!(again.updates.is_empty() && again.gaps.is_empty());
    // ...and the published count never moved: only a rise past 9 reports.
    set_count(&mut rows, 1, 7);
    let still = cursor.refresh_with(&mut rows, 100, window);
    assert!(still.updates.is_empty() && still.gaps.is_empty());
    set_count(&mut rows, 1, 12);
    let recovered = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&recovered), [(1, 12)]);
    assert!(recovered.gaps.is_empty());
}

#[test]
fn count_refresh_reports_a_vanished_tracked_row_once_as_integrity() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    rows.insert(key(1, 0), None); // vanished between sweeps
    let window = Instant::now() + Duration::from_secs(5);
    let read = cursor.refresh_with(&mut rows, 100, window);
    assert!(read.updates.is_empty());
    assert_eq!(read.gaps.len(), 1);
    assert_eq!(read.gaps[0].0.image.task_cookie, 1);
    assert_eq!(read.gaps[0].1, None);
    assert_eq!(read.gaps[0].2, CallerRowFault::Vanished);
    let again = cursor.refresh_with(&mut rows, 100, window);
    assert!(again.gaps.is_empty(), "a row's gap is reported once");
}

#[test]
fn count_refresh_uses_batch_where_it_works() {
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    for cookie in 1..=3 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = witnessed(&mut rows, 64);
    // The witness sweep is always per-key.
    assert_eq!(rows.batch_calls, 0);
    assert!(rows.syscalls > 0);
    rows.syscalls = 0;
    for (cookie, count) in [(1, 11), (2, 12), (3, 13)] {
        set_count(&mut rows, cookie, count);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&first), [(1, 11), (2, 12)]);
    assert!(first.row_bound_reached && !first.sweep_completed);
    assert_eq!(rows.batch_calls, 1);
    assert_eq!(rows.syscalls, 0, "batch issues no per-key lookup");
    let second = cursor.refresh_with(&mut rows, 2, window);
    assert_eq!(updates_of(&second), [(3, 13)]);
    assert!(second.sweep_completed);
    assert_eq!(rows.batch_calls, 2);
    assert_eq!(rows.syscalls, 0);
}

#[test]
fn count_refresh_batch_walks_every_bucket_exactly_once_across_quanta() {
    // P1: the batch continuation is an opaque bucket token, never a key.
    // A >1-quantum traversal over a kernel-faithful bucket map re-reads
    // every tracked row exactly once and completes only past the last
    // bucket — including the final ENOENT-with-rows step.
    let mut rows = FakeRows {
        batch_supported: true,
        nbuckets: 4,
        ..Default::default()
    };
    // Cookies whose low words scatter far past the last bucket: key
    // bytes as a continuation would skip or repeat buckets.
    for cookie in 100..=104 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = witnessed(&mut rows, 64);
    for cookie in 100..=104 {
        set_count(&mut rows, cookie, cookie);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let mut quanta = 0;
    let mut updates = Vec::new();
    let last_carried_rows = loop {
        let read = cursor.refresh_with(&mut rows, 2, window);
        quanta += 1;
        assert!(quanta <= 10, "the sweep never completed");
        assert!(read.read_failures.is_empty(), "{:?}", read.read_failures);
        updates.extend(updates_of(&read));
        if read.sweep_completed {
            assert!(!read.sweep_gaps);
            break !read.updates.is_empty();
        }
    };
    assert!(quanta > 1, "the traversal must span quanta");
    assert_eq!(updates.len(), 5, "every tracked row re-read: {updates:?}");
    for cookie in 100..=104 {
        assert_eq!(
            rows.visits.get(&cookie).copied().unwrap_or(0),
            1,
            "row {cookie} re-read exactly once: {:?}",
            rows.visits
        );
    }
    assert!(
        last_carried_rows,
        "the completing step carries rows (final ENOENT with rows)"
    );
}

#[test]
fn count_refresh_batch_resumes_its_token_after_an_interrupted_sweep() {
    // P1: a transport failure mid-sweep keeps the batch token: the next
    // sweep still covers every row exactly once.
    let mut rows = FakeRows {
        batch_supported: true,
        nbuckets: 4,
        ..Default::default()
    };
    for cookie in 100..=104 {
        rows.insert(key(cookie, 0), Some(value(40, 0)));
    }
    let mut cursor = witnessed(&mut rows, 64);
    for cookie in 100..=104 {
        set_count(&mut rows, cookie, cookie);
    }
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 2, window);
    assert!(!first.sweep_completed);
    assert!(!first.updates.is_empty());
    rows.fail_batch = true;
    let failed = cursor.refresh_with(&mut rows, 2, window);
    assert!(!failed.sweep_completed);
    assert_eq!(failed.read_failures.len(), 1);
    rows.fail_batch = false;
    // The visitation history is retained across the failure: the resumed
    // sweep continues from the retained token, so the interrupted +
    // resumed quanta together visit every row exactly once. A
    // restart-from-zero would re-visit the first quantum's buckets.
    let first_visits = rows.visits.clone();
    assert_eq!(
        first_visits.values().sum::<usize>(),
        first.updates.len(),
        "the first quantum visits exactly what it reports: {first_visits:?}"
    );
    // Advance again so every row reports past its new baseline.
    for cookie in 100..=104 {
        set_count(&mut rows, cookie, cookie + 1000);
    }
    let mut quanta = 0;
    let mut updates = Vec::new();
    loop {
        let read = cursor.refresh_with(&mut rows, 2, window);
        quanta += 1;
        assert!(quanta <= 10, "the resumed sweep never completed");
        updates.extend(updates_of(&read));
        if read.sweep_completed {
            break;
        }
    }
    // The resumed sweep continues from the retained token: rows the
    // first quantum already reported are not owed a second visit.
    for cookie in 100..=104 {
        assert_eq!(
            rows.visits.get(&cookie).copied().unwrap_or(0),
            1,
            "row {cookie} visited exactly once across the failure: {:?}",
            rows.visits
        );
    }
    assert_eq!(
        updates.len() + first.updates.len(),
        5,
        "interrupted + resumed quanta report every row exactly once: {updates:?}"
    );
}

#[test]
fn count_refresh_falls_back_to_per_key_where_batch_is_unsupported() {
    let mut rows = FakeRows::default(); // batch unsupported
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    rows.syscalls = 0;
    set_count(&mut rows, 1, 6);
    set_count(&mut rows, 2, 7);
    let window = Instant::now() + Duration::from_secs(5);
    let first = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&first), [(1, 6), (2, 7)]);
    assert!(first.sweep_completed);
    assert_eq!(rows.batch_calls, 1, "the probe runs once");
    assert!(rows.syscalls > 0, "unsupported batch falls back to per-key");
    // The latch holds: no second probe.
    set_count(&mut rows, 1, 8);
    let second = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&second), [(1, 8)]);
    assert_eq!(rows.batch_calls, 1, "unsupported stays latched");
}

#[test]
fn a_batch_probe_error_fails_the_quantum_and_retries_next_pass() {
    let mut rows = FakeRows {
        batch_supported: true,
        fail_batch: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, 6);
    let window = Instant::now() + Duration::from_secs(5);
    let failed = cursor.refresh_with(&mut rows, 100, window);
    assert!(failed.updates.is_empty());
    assert!(!failed.sweep_completed);
    assert_eq!(failed.read_failures.len(), 1);
    assert!(
        failed.read_failures[0].contains("count refresh"),
        "{}",
        failed.read_failures[0]
    );
    assert!(
        failed.read_failures[0].contains("injected batch failure"),
        "{}",
        failed.read_failures[0]
    );
    // A transport error is not a probe verdict: the next pass probes again.
    rows.fail_batch = false;
    let retried = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&retried), [(1, 6)]);
    assert_eq!(rows.batch_calls, 2);
}

#[test]
fn count_refresh_honors_an_expired_deadline_without_syscalls() {
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    rows.syscalls = 0;
    rows.batch_calls = 0;
    let expired = cursor.refresh_with(&mut rows, 100, Instant::now() - Duration::from_secs(1));
    assert!(expired.deadline_reached && expired.visited == 0);
    assert!(expired.updates.is_empty());
    assert_eq!(rows.syscalls, 0);
    assert_eq!(rows.batch_calls, 0, "an expired deadline probes nothing");
}

#[test]
fn a_deadline_starved_refresh_reports_starvation_on_the_batch() {
    // F1: the witness and refresh share the window's deadline and the
    // witness runs first — when the witness scan consumes the window,
    // the refresh reports deadline_reached with no failures, no gaps,
    // and no sweep, and the batch carries that starvation beside the
    // witness flag so discovery withholds quiet.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut first = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut first, window, 8);
    assert!(first.refresh_sweep_completed);
    assert!(!first.refresh_deadline_reached);
    // The next pass's window expires during the witness scan: the
    // refresh never runs.
    let starved = ReadWindow::new(16, Instant::now() - Duration::from_secs(1)).unwrap();
    let mut second = read_witnesses_from(None, &mut book, CapturePhase::Active, starved);
    read_rows_from_with(&mut rows, &mut book, &mut second, starved, 8);
    assert!(
        second.deadline_reached,
        "the witness hit the expired deadline"
    );
    assert!(
        second.refresh_deadline_reached,
        "starvation rides the batch beside the witness flag"
    );
    assert!(!second.refresh_sweep_completed);
    assert!(
        second.read_failures.is_empty() && !second.refresh_sweep_gaps,
        "starvation carries no failures or gaps"
    );
}

#[test]
fn count_lookup_stamp_precedes_the_batch_stamp() {
    // Round 5, anchor skew (astra-R5-N2): the count-refresh lookup
    // stamp is taken when the refresh begins (before the quantum)
    // while the batch stamp is taken after it — every count here was
    // observed at or after the lookup stamp.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut batch, window, 8);
    assert_ne!(
        batch.counts_read_ns, 0,
        "the lookup stamp is taken when the refresh begins"
    );
    assert_ne!(
        batch.counts_read_ns,
        u64::MAX,
        "the lookup clock read succeeded"
    );
    assert!(
        batch.counts_read_ns <= batch.rows_read_ns,
        "the lookup begins before the batch stamp: {} <= {}",
        batch.counts_read_ns,
        batch.rows_read_ns
    );
}

#[test]
fn row_and_refresh_brackets_bound_interleaved_counts() {
    // Independent hand-scripted instants: row PRE=100, row lookup=120,
    // refresh PRE=140, refresh lookup=160, common POST=180. A count read
    // during either quantum cannot be observed before that lookup.
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    struct InterleavedRows<'a> {
        inner: FakeRows,
        clock: &'a std::cell::Cell<u64>,
        lookups: std::collections::VecDeque<(u64, u64)>,
    }
    impl CallerUseIo for InterleavedRows<'_> {
        fn next_key(&mut self, after: Option<&CallerObjectKey>) -> Result<Option<CallerObjectKey>> {
            self.inner.next_key(after)
        }

        fn lookup(&mut self, key: &CallerObjectKey) -> Result<Option<CallerObjectUse>> {
            let (lookup_ns, count) = self.lookups.pop_front().expect("scripted count lookup");
            let mut value = self.inner.lookup(key)?;
            value.as_mut().unwrap().entry_count = count;
            self.clock.set(lookup_ns + 20);
            Ok(value)
        }
    }
    let clock = std::cell::Cell::new(100);
    let mut rows = InterleavedRows {
        inner: FakeRows::default(),
        clock: &clock,
        lookups: [(120, 5), (160, 6)].into(),
    };
    rows.inner.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut batch = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with_clock(&mut rows, &mut book, &mut batch, window, 8, &mut || {
        clock.get()
    });
    assert_eq!(batch.rows[0].entry_count, 5);
    assert_eq!(
        batch.counts[0].count, 6,
        "a call between lookups advances the count"
    );
    assert_eq!(batch.rows_anchor_ns, 100, "row PRE precedes its lookup");
    assert_eq!(
        batch.counts_read_ns, 140,
        "refresh PRE precedes its own lookup"
    );
    assert!(
        batch.counts_read_ns > 120,
        "refresh PRE follows the row lookup"
    );
    assert!(
        batch.rows_read_ns >= 160,
        "observation POST bounds the refresh lookup"
    );
    assert_eq!(batch.rows_read_ns, 180);
}

#[test]
fn count_refresh_with_a_zero_row_bound_reads_nothing() {
    let mut rows = FakeRows {
        batch_supported: true,
        ..Default::default()
    };
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, 6);
    rows.syscalls = 0;
    rows.batch_calls = 0;
    let read = cursor.refresh_with(&mut rows, 0, Instant::now() + Duration::from_secs(5));
    assert!(read.row_bound_reached && read.visited == 0);
    assert!(read.updates.is_empty());
    assert_eq!(rows.syscalls, 0);
    assert_eq!(rows.batch_calls, 0);
}

#[test]
fn count_refresh_clamps_at_the_saturation_ceiling() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, CALLER_ENTRY_COUNT_SATURATED + 4);
    let window = Instant::now() + Duration::from_secs(5);
    let read = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(read.updates.len(), 1);
    assert_eq!(
        read.updates[0].1.saturated_entry_count(),
        CALLER_ENTRY_COUNT_SATURATED
    );
    // Past the ceiling the published count rests: no further updates.
    set_count(&mut rows, 1, u64::MAX);
    let again = cursor.refresh_with(&mut rows, 100, window);
    assert!(again.updates.is_empty() && again.gaps.is_empty());
}

#[test]
fn witness_reads_carry_first_sight_counts_and_refresh_them_within_the_same_window() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(
        key(2, 0),
        Some(CallerObjectUse {
            entry_count: 3,
            ..value(40, 1)
        }),
    );
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    // First read: rows carry their first-sight counts; the refresh finds no
    // advance past the just-seeded baselines.
    let mut first = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut first, window, 8);
    assert_eq!(first.rows.len(), 2);
    assert_eq!(first.rows[0].entry_count, 1);
    assert_eq!(first.rows[1].entry_count, 3);
    assert!(first.counts.is_empty());
    assert!(first.refresh_sweep_completed && !first.refresh_sweep_gaps);
    // Second read: the new row reports with its count, the advanced row
    // refreshes, the quiet row stays silent.
    rows.insert(key(3, 0), Some(value(40, 0)));
    set_count(&mut rows, 1, 9);
    let mut second = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut second, window, 8);
    assert_eq!(second.rows.len(), 1);
    assert_eq!(second.rows[0].entry_count, 1);
    assert_eq!(second.counts.len(), 1);
    assert_eq!(second.counts[0].object, delta.endpoints[0].object);
    assert_eq!(second.counts[0].image.task_cookie, 1);
    assert_eq!(second.counts[0].image.exec_id, 7);
    assert_eq!(second.counts[0].count, 9);
    assert!(second.refresh_sweep_completed);
}

#[test]
fn a_count_decrease_in_a_witness_read_lands_in_integrity_never_in_counts() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let delta = fixture.pass("a.so", 2);
    for endpoint in &delta.endpoints {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut first = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut first, window, 8);
    set_count(&mut rows, 1, 9);
    let mut second = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut second, window, 8);
    assert_eq!(second.counts.len(), 1);
    set_count(&mut rows, 1, 4);
    let mut third = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut third, window, 8);
    assert!(third.counts.is_empty(), "a decrease is never published");
    assert_eq!(third.integrity.len(), 1);
    assert_eq!(third.integrity_total, 1);
    assert_eq!(book.integrity_total, 1);
    assert!(
        third.integrity[0].reason.contains("decreased 9->4")
            && third.integrity[0].reason.contains("stays 9"),
        "{}",
        third.integrity[0].reason
    );
}

#[test]
fn count_refresh_records_read_failures_and_marks_gappy_sweeps() {
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    let mut cursor = witnessed(&mut rows, 64);
    set_count(&mut rows, 1, 6);
    set_count(&mut rows, 2, 7);
    rows.unreadable.insert(2);
    let window = Instant::now() + Duration::from_secs(5);
    let read = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&read), [(1, 6)]);
    assert_eq!(read.read_failures.len(), 1);
    assert!(
        read.sweep_completed && read.sweep_gaps,
        "the sweep skipped a row"
    );
    // The skipped row is retried by the next sweep, never dropped.
    rows.unreadable.clear();
    let retried = cursor.refresh_with(&mut rows, 100, window);
    assert_eq!(updates_of(&retried), [(2, 7)]);
    assert!(retried.sweep_completed && !retried.sweep_gaps);
}

/// A corrupt re-read names an endpoint the capture never published, or
/// one bound to another object: integrity evidence with the raw key and
/// value, never a `published` indexing panic and never a published
/// count (H-C3R2).
#[test]
fn a_refresh_value_naming_an_unpublished_or_rebound_endpoint_is_integrity() {
    let mut book = test_book(8, 8, None);
    let mut fixture = SetFixture::new(8);
    let first = fixture.pass("a.so", 1);
    let second = fixture.pass("b.so", 1);
    for endpoint in first.endpoints.iter().chain(&second.endpoints) {
        book.published.insert(endpoint.id.0, endpoint.object);
    }
    let other = second.endpoints[0];
    assert_ne!(
        other.object, first.endpoints[0].object,
        "the second provider retains another object"
    );
    let mut rows = FakeRows::default();
    rows.insert(key(1, 0), Some(value(40, 0)));
    rows.insert(key(2, 0), Some(value(40, 0)));
    let window = ReadWindow::new(16, Instant::now() + Duration::from_secs(5)).unwrap();
    let mut seen = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut seen, window, 8);
    assert_eq!(seen.rows.len(), 2);
    assert!(seen.counts.is_empty());
    // Both rows advance, but their re-read values name endpoints that
    // no longer validate: never published, and bound to another object.
    set_count(&mut rows, 1, 9);
    set_count(&mut rows, 2, 9);
    let (_, one) = rows
        .rows
        .get_mut(&super::super::callers::row_key(&key(1, 0)))
        .unwrap();
    one.as_mut().unwrap().witness_endpoint = 7;
    let (_, two) = rows
        .rows
        .get_mut(&super::super::callers::row_key(&key(2, 0)))
        .unwrap();
    two.as_mut().unwrap().witness_endpoint = other.id.0;
    let mut reread = read_witnesses_from(None, &mut book, CapturePhase::Active, window);
    read_rows_from_with(&mut rows, &mut book, &mut reread, window, 8);
    assert!(reread.counts.is_empty(), "no corrupt count publishes");
    assert_eq!(reread.integrity.len(), 2);
    assert_eq!(reread.integrity_total, 2);
    assert_eq!(book.integrity_total, 2);
    let reasons: Vec<&str> = reread
        .integrity
        .iter()
        .map(|row| row.reason.as_str())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("never published")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("bound to object")),
        "{reasons:?}"
    );
    assert!(
        reread.integrity.iter().all(|row| row.value.is_some()),
        "the corrupt values stay as evidence"
    );
}

/// The descriptor preflight admits exactly the usage shape on
/// every build and flag: Singles N=4096 needs 4096 + 3 + 64 =
/// 4163 free descriptors (2 roots + DISCOVERY + reserve), and one
/// fewer refuses. The optional INFO ring is never preflighted —
/// even with `--provider-info` requested, where exactly 4163
/// free must still admit (the ring open at activation is the
/// soft probe, degrading the INFO lane alone on `EMFILE`).
/// Info returns stay excluded the same way.
#[test]
fn fd_preflight_counts_two_roots_plus_discovery_ring() {
    for backend in [AttachBackend::Singles, AttachBackend::Multi] {
        let links = entry_link_bound(backend, 4096);
        let need = links + 3 + FD_RESERVE;
        assert!(
            fd_preflight(backend, 4096, need + 100, 100).is_ok(),
            "{backend:?}: 4096 entries fit in {need} free descriptors"
        );
        assert!(
            fd_preflight(backend, 4096, need - 1 + 100, 100).is_err(),
            "{backend:?}: 4096 entries refuse {} free descriptors",
            need - 1
        );
    }
    assert_eq!(entry_link_bound(AttachBackend::Singles, 4096), 4096);
}

/// One named-entries pass over a fresh provider: entries are
/// (function name, file offset) pairs, so info endpoints absorb
/// with their kinds. Scan-only entries lower as `unknown` names (a
/// positional guess, never presented); the names below stand in for
/// the operator-authorized claim a manifest-backed lowering would
/// produce, which is exactly the input `absorb` reads.
fn absorb_named(
    fixture: &mut SetFixture,
    name: &str,
    entries: &[(&'static str, u64)],
) -> TargetDelta {
    let path = fx::provider(&fixture.dir, name, &format!("provider-{name}"));
    fixture.paths.push(path);
    let files: Vec<(&std::path::Path, String)> = fixture
        .paths
        .iter()
        .map(|path| (path.as_path(), format!("sha-{}", path.display())))
        .collect();
    let borrowed: Vec<(&std::path::Path, &str)> = files
        .iter()
        .map(|(path, sha)| (*path, sha.as_str()))
        .collect();
    let pins = fx::pass_pins(&borrowed);
    let offsets: Vec<u64> = entries.iter().map(|(_, offset)| *offset).collect();
    let scanned = fx::module(&pins, fixture.paths.last().unwrap(), &offsets);
    let mut plan = fx::lower_named(
        &[scanned],
        &pins,
        AdmissionPolicy::Inventory(fixture.set.budget()),
    );
    for index in 0..plan.slots.len() {
        if !plan.is_active(index as u32) {
            continue;
        }
        let offset = plan.slots[index].file_offset;
        if let Some((entry_name, _)) = entries.iter().find(|(_, want)| *want == offset) {
            plan.slots[index].names = vec![entry_name.to_string()];
        }
    }
    fixture.set.absorb(&plan, &pins).delta
}

/// Keymeta Task 7 (spec §17.4): info endpoints link the inventory
/// info entry pair (per ABI); every other endpoint keeps its usage
/// entry. Cold-only proof at selection time.
#[test]
fn info_entry_selection_pins_the_cold_pair() {
    use p11scope_manifest::elf::ElfAbi;
    assert_eq!(
        entry_program_for(ElfAbi::Lp64, None),
        "p11_usage_entry_lp64"
    );
    assert_eq!(
        entry_program_for(ElfAbi::Ilp32, None),
        "p11_usage_entry_ia32"
    );
    for kind in [1, 2, 3] {
        assert_eq!(
            entry_program_for(ElfAbi::Lp64, Some(kind)),
            "p11_info_entry_lp64",
            "kind {kind}"
        );
        assert_eq!(
            entry_program_for(ElfAbi::Ilp32, Some(kind)),
            "p11_info_entry_ia32",
            "kind {kind}"
        );
    }
}

/// Keymeta Task 7 Singles routing (spec §17.4, fix8 I1): the info
/// entries substitute usage entries (+0 entry links) and each info
/// endpoint attempts one return link (+1 per info endpoint). The
/// kind publishes once per endpoint, after its return link.
#[test]
fn singles_info_endpoints_substitute_entries_and_attempt_one_return_each() {
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[
            ("C_GetInfo", 0x1000),
            ("C_GetTokenInfo", 0x1010),
            ("C_Sign", 0x1020),
        ],
    );
    assert_eq!(delta_ids(&delta), [0, 1, 2]);
    assert_eq!(delta.endpoints[0].info_kind, Some(INFO_KIND_PROVIDER));
    assert_eq!(delta.endpoints[1].info_kind, Some(INFO_KIND_TOKEN));
    assert_eq!(delta.endpoints[2].info_kind, None);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(receipt.info_return_deferred, 0);
    let log = harness.io.log.lock().unwrap();
    assert_eq!(log.programs.get(&0), Some(&"p11_info_entry_lp64"));
    assert_eq!(log.programs.get(&1), Some(&"p11_info_entry_lp64"));
    assert_eq!(log.programs.get(&2), Some(&"p11_usage_entry_lp64"));
    let returns: Vec<u32> = log
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::Return(id) => Some(*id),
            _ => None,
        })
        .collect();
    assert_eq!(returns, [0, 1], "one attempted return per info endpoint");
    let published: Vec<(u32, u8)> = log
        .ops
        .iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((*endpoint, *kind)),
            _ => None,
        })
        .collect();
    assert_eq!(
        published,
        [(0, INFO_KIND_PROVIDER), (1, INFO_KIND_TOKEN)],
        "each kind publishes once, after its return link"
    );
}

/// Keymeta Task 7 Multi routing (spec §17.4, fix8 I1): the info
/// endpoints split out of their usage groups into their own groups
/// per (object, info entry program): +G entry-group links and +G
/// return-group links, where G is the number of distinct (object,
/// ABI) info pairs (one provider object × one ABI here). Each info
/// entry group attempts its return group inline, before its members
/// mark attached, so every member still lands in exactly one receipt
/// bucket.
#[test]
fn multi_info_endpoints_split_into_their_own_entry_and_return_groups() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[
            ("C_GetInfo", 0x1000),
            ("C_GetTokenInfo", 0x1010),
            ("C_Sign", 0x1020),
        ],
    );
    let mut harness = Harness::multi(64, None);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1, 2]);
    assert_eq!(receipt.info_return_deferred, 0);
    assert_eq!(
        harness.group_ops(),
        [
            ("p11_info_entry_lp64", vec![0, 1]),
            ("p11_info_return", vec![0, 1]),
            ("p11_usage_entry_lp64", vec![2]),
        ],
        "info entry group (+G) with its return group (+G), then the usage group"
    );
    harness.assert_group_invariants();
}

/// Keymeta Task 7 EMFILE deferral (spec §17.4, N4): a return link
/// that meets EMFILE leaves the endpoint attached (the usage entry
/// still records), reports the named counted `info_return_deferred`
/// gap, keeps kind 0 (no stash, zero `INFO_START` rows), and retries
/// from the private pending list on a later extend: the retry links
/// the return, publishes `INFO_KIND` once, and info records flow.
#[test]
fn info_return_emfile_defers_with_the_named_gap_and_retries() {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_TOKEN;
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::new(64, None);
    harness.io.emfile_returns.insert(1);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1], "entries still link");
    assert_eq!(receipt.info_return_deferred, 1);
    assert!(!receipt.fd_exhausted, "the capture never stops");
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let published: Vec<(u32, u8)> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((endpoint, kind)),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 1, "kind 0 keeps endpoint 1 unpublished");
    assert_eq!(published[0].0, 0);
    // The retry links the return and publishes the kind once.
    harness.io.emfile_returns.clear();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_return_deferred, 0);
    assert!(harness.book.info_return_pending.is_empty());
    let published: Vec<(u32, u8)> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((endpoint, kind)),
            _ => None,
        })
        .collect();
    assert_eq!(published.len(), 2);
    assert!(published.contains(&(1, INFO_KIND_TOKEN)));
    let returns = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::Return(_)))
        .count();
    assert_eq!(returns, 2, "both info returns end linked");
}

/// Keymeta Task 7 revocation (spec §17.4): a later pass that proves
/// an attached endpoint's names aliased clears its INFO_KIND cell
/// (barring new stashes), purges its pending info return (never
/// retried, never published) and leaves usage coverage intact —
/// the endpoint stays attached with its entry link held.
#[test]
fn extend_revokes_info_kinds_purges_pendings_and_keeps_usage() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::new(64, None);
    harness.io.emfile_returns.insert(1);
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&first.attached), [0, 1], "entries still link");
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0), EndpointId(1)],
    };
    let receipt = harness.extend(revoke, &fixture.set);
    assert_eq!(receipt.info_revoked, 2);
    assert_eq!(receipt.info_revoke_failed, 0);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "revocation purges pending info returns"
    );
    let revoked: Vec<u32> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::RevokeInfoKind(id) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(revoked, [0, 1], "both cells clear");
    assert!(harness.book.attached.contains(&0));
    assert!(harness.book.attached.contains(&1));
    assert!(!harness.book.failed.contains_key(&0));
    assert!(!harness.book.failed.contains_key(&1));
    // No retry after the purge: clearing EMFILE and extending links
    // nothing new and publishes nothing for the revoked endpoint.
    harness.io.emfile_returns.clear();
    let ops_before = harness.ops().len();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(
        harness.ops().len(),
        ops_before,
        "purged pendings never retry"
    );
    let published: Vec<(u32, u8)> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::PublishInfoKind(endpoint, kind) => Some((endpoint, kind)),
            _ => None,
        })
        .collect();
    assert!(
        published.iter().all(|(endpoint, _)| *endpoint == 0),
        "only the pre-revocation publish stands: {published:?}"
    );
}

/// Keymeta Task 7 revocation (spec §17.4): an endpoint revoked
/// before its first extend attaches as usage-only — the info entry
/// never links, no return links, no kind publishes — while the
/// revocation still counts.
#[test]
fn extend_downgrades_revoked_fresh_endpoints_to_usage_only() {
    let mut fixture = SetFixture::new(64);
    let mut delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    assert!(delta.endpoints[0].info_kind.is_some());
    delta.info_revoked.push(delta.endpoints[0].id);
    let mut harness = Harness::new(64, None);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_revoked, 1);
    assert_eq!(receipt.info_revoke_failed, 0);
    assert_eq!(ids(&receipt.attached), [0], "the usage entry still links");
    let log = harness.io.log.lock().unwrap();
    assert_eq!(
        log.programs.get(&0),
        Some(&"p11_usage_entry_lp64"),
        "a revoked fresh endpoint links the usage entry"
    );
    assert!(
        !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
        "no info return links: {:?}",
        log.ops
    );
    assert!(
        !log.ops
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(..))),
        "no kind publishes: {:?}",
        log.ops
    );
    assert!(
        log.ops.iter().any(|op| matches!(op, Op::RevokeInfoKind(0))),
        "the cell clears: {:?}",
        log.ops
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): on a kernel the
/// self-probe reports affected — the 6.11–6.13
/// uretprobe-vs-seccomp behavior, injected here as a verdict, never
/// a version range (`uretprobe_hazard` proves the kernel and
/// forbids `uname`) — an info endpoint attaches usage-only: the
/// usage entry links, no return links, no kind publishes, and the
/// refusal counts the named gap.
#[test]
fn info_returns_refused_on_affected_kernels_attach_usage_only() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    assert!(delta.endpoints[0].info_kind.is_some());
    let mut harness = Harness::new(64, None);
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall through seccomp \
             (self-probe: the probe child was killed by SIGSYS) and a sibling thread \
             may be confined or the target may install a filter after attach, so \
             attaching a uretprobe might kill it"
                .into(),
        ))
    }));
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert_eq!(ids(&receipt.attached), [0], "the usage entry still links");
    let log = harness.io.log.lock().unwrap();
    assert_eq!(
        log.programs.get(&0),
        Some(&"p11_usage_entry_lp64"),
        "a hazard-refused endpoint links the usage entry"
    );
    assert!(
        !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
        "no info return links: {:?}",
        log.ops
    );
    assert!(
        !log.ops
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(..))),
        "no kind publishes: {:?}",
        log.ops
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): on an unknown
/// kernel — the probe could not reach a verdict — a Multi info
/// group downgrades every member: usage entries link in their
/// groups, no return group links, no kind publishes, and the
/// refusal counts one per member.
#[test]
fn info_returns_refused_on_unknown_kernels_skip_multi_return_groups() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::multi(64, None);
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel could not be shown to exempt the uretprobe trampoline's \
             syscall (the probe child exited 3); a sibling thread may be confined \
             or the target may install a filter after attach, so attaching a \
             uretprobe might kill it"
                .into(),
        ))
    }));
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 2);
    assert_eq!(ids(&receipt.attached), [0, 1]);
    assert_eq!(
        harness.group_ops(),
        [("p11_usage_entry_lp64", vec![0, 1])],
        "usage entries link in their group: {:?}",
        harness.group_ops()
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(..))),
        "no kind publishes: {:?}",
        harness.ops()
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): the first refusal
/// sticks for the capture — later extends downgrade without
/// re-probing, so an affected kernel sees exactly one self-probe no
/// matter how many info endpoints arrive afterwards.
#[test]
fn info_return_refusal_is_sticky_and_probes_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut fixture = SetFixture::new(64);
    let first = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut harness = Harness::new(64, None);
    let probes = std::sync::Arc::new(AtomicUsize::new(0));
    let counting = probes.clone();
    harness.book.set_info_return_gate(Box::new(move |_, _| {
        counting.fetch_add(1, Ordering::SeqCst);
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall".into(),
        ))
    }));
    let receipt = harness.extend(first, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert_eq!(probes.load(Ordering::SeqCst), 1);
    // The verdict source turns clean, but the capture already
    // refused: the next info endpoint still downgrades, with no
    // second probe.
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Ok(crate::uretprobe_hazard::ReturnProbeAdmission::for_test())
    }));
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    let receipt = harness.extend(second, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert_eq!(probes.load(Ordering::SeqCst), 1, "no second probe");
    let log = harness.io.log.lock().unwrap();
    assert_eq!(log.programs.get(&1), Some(&"p11_usage_entry_lp64"));
    assert!(
        !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
        "no info return links: {:?}",
        log.ops
    );
}

/// A failed INFO lane (its programs refused to load, or its ring
/// refused to open) degrades alone: info endpoints link their
/// usage entries, no return links and no kind publishes happen,
/// each downgrade counts, the named cause rides the first
/// receipt exactly once, and usage endpoints beside them attach
/// untouched.
#[test]
fn info_lane_unavailable_attaches_usage_only_and_names_the_gap_once() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetTokenInfo", 0x1010), ("C_Sign", 0x2000)],
    );
    assert!(delta.endpoints[0].info_kind.is_some());
    assert!(delta.endpoints[1].info_kind.is_none());
    let mut harness = Harness::new(64, None);
    harness.book.info_lane_gap =
        Some("provider-info program p11_info_entry_lp64 failed to load: injected".into());
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0, 1], "usage rows still attach");
    assert_eq!(receipt.info_lane_unavailable, 1);
    assert_eq!(
        receipt.info_lane_reason.as_deref(),
        Some("provider-info program p11_info_entry_lp64 failed to load: injected")
    );
    assert_eq!(receipt.info_return_refused_hazard, 0);
    {
        let log = harness.io.log.lock().unwrap();
        assert_eq!(
            log.programs.get(&0),
            Some(&"p11_usage_entry_lp64"),
            "a degraded info endpoint links the usage entry"
        );
        assert!(
            !log.ops.iter().any(|op| matches!(op, Op::Return(_))),
            "no info return links: {:?}",
            log.ops
        );
        assert!(
            !log.ops
                .iter()
                .any(|op| matches!(op, Op::PublishInfoKind(..))),
            "no kind publishes: {:?}",
            log.ops
        );
    }
    // Later info endpoints keep downgrading counted, but the
    // named cause is reported only on the first receipt.
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    let receipt = harness.extend(second, &fixture.set);
    assert_eq!(ids(&receipt.attached), [2]);
    assert_eq!(receipt.info_lane_unavailable, 1);
    assert_eq!(receipt.info_lane_reason, None);
}

/// Keymeta Task 7 hazard admission (spec §17.4): a Singles info
/// return parked by EMFILE drops at its retry once the gate
/// refuses — counted once — instead of linking.
#[test]
fn info_return_refusal_drops_pending_singles_returns() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut harness = Harness::new(64, None);
    harness.io.emfile_returns.insert(0);
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    harness.io.emfile_returns.clear();
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall".into(),
        ))
    }));
    let returns_before = harness
        .ops()
        .iter()
        .filter(|op| matches!(op, Op::Return(_)))
        .count();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 1);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the refused pending drops instead of retrying"
    );
    assert_eq!(
        harness
            .ops()
            .iter()
            .filter(|op| matches!(op, Op::Return(_)))
            .count(),
        returns_before,
        "no return links after the refusal"
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4): a parked Multi
/// info-return group drops whole at its retry once the gate
/// refuses — counted per site — instead of filtering or linking.
#[test]
fn info_return_refusal_drops_pending_multi_groups() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[
            ("C_GetInfo", 0x1000),
            ("C_GetTokenInfo", 0x1010),
            ("C_GetMechanismInfo", 0x1020),
        ],
    );
    let mut harness = Harness::multi(64, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    harness.io.emfile_returns.clear();
    harness.book.set_info_return_gate(Box::new(|_, _| {
        Err(crate::uretprobe_hazard::Action::Refuse(
            "this kernel filters the uretprobe trampoline's syscall".into(),
        ))
    }));
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 3);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the refused group drops instead of retrying"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links after the refusal: {:?}",
        harness.group_ops()
    );
}

/// Keymeta Task 7 hazard admission (spec §17.4, control): a clean
/// verdict links info returns and publishes kinds as before, and
/// the retained approval serves later extends without re-probing.
#[test]
fn info_returns_admitted_after_clean_verdict_link_returns() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut fixture = SetFixture::new(64);
    let first = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut harness = Harness::new(64, None);
    let probes = std::sync::Arc::new(AtomicUsize::new(0));
    let counting = probes.clone();
    harness.book.set_info_return_gate(Box::new(move |_, _| {
        counting.fetch_add(1, Ordering::SeqCst);
        Ok(crate::uretprobe_hazard::ReturnProbeAdmission::for_test())
    }));
    let receipt = harness.extend(first, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 0);
    assert_eq!(ids(&receipt.attached), [0]);
    assert_eq!(probes.load(Ordering::SeqCst), 1, "the gate is consulted");
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    let receipt = harness.extend(second, &fixture.set);
    assert_eq!(receipt.info_return_refused_hazard, 0);
    assert_eq!(
        probes.load(Ordering::SeqCst),
        1,
        "the retained approval serves the second extend"
    );
    let log = harness.io.log.lock().unwrap();
    assert_eq!(log.programs.get(&0), Some(&"p11_info_entry_lp64"));
    assert_eq!(log.programs.get(&1), Some(&"p11_info_entry_lp64"));
    assert!(
        log.ops.iter().any(|op| matches!(op, Op::Return(0))),
        "info returns link on clean verdicts: {:?}",
        log.ops
    );
    assert!(
        log.ops
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(0, _))),
        "kinds publish on clean verdicts: {:?}",
        log.ops
    );
}

/// Keymeta Task 7 revocation authority (spec §17.4): a failed
/// revoke write keeps the endpoint revoked userspace-side — the
/// failure counts, the write requeues, usage stays intact, no kind
/// re-publishes — and the next extend retries the cell write to
/// success. A stable endpoint beside it keeps its kind throughout:
/// no revoke op, no purge, no downgrade.
#[test]
fn revoke_write_failure_keeps_endpoint_revoked_and_retries() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    let mut harness = Harness::new(64, None);
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(ids(&first.attached), [0, 1], "entries still link");
    // Revoke endpoint 0 only; its cell write fails this extend.
    harness.io.fail_revokes.insert(0);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0)],
    };
    let receipt = harness.extend(revoke, &fixture.set);
    assert_eq!(receipt.info_revoked, 0, "no cell cleared");
    assert_eq!(receipt.info_revoke_failed, 1, "the failure counts");
    assert_eq!(
        harness.book.pending_info_revoke,
        std::collections::VecDeque::from([EndpointId(0)]),
        "the write requeues"
    );
    // Usage stays intact on the revoked endpoint, and nothing
    // re-publishes a kind for it.
    assert!(harness.book.attached.contains(&0));
    assert!(!harness.book.failed.contains_key(&0));
    // The stable endpoint keeps its kind: revoked nowhere.
    let revoked: Vec<u32> = harness
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::RevokeInfoKind(id) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(revoked, [0], "only the revoked endpoint writes");
    // The fault clears: the next extend retries the queued write to
    // success and publishes nothing new for the revoked endpoint.
    harness.io.fail_revokes.clear();
    let ops_before = harness.ops().len();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_revoked, 1, "the retry clears the cell");
    assert_eq!(receipt.info_revoke_failed, 0);
    assert!(
        harness.book.pending_info_revoke.is_empty(),
        "nothing requeues after success"
    );
    let fresh: Vec<Op> = harness.ops().into_iter().skip(ops_before).collect();
    assert!(
        fresh
            .iter()
            .all(|op| !matches!(op, Op::PublishInfoKind(0, _))),
        "no kind re-publishes for the revoked endpoint: {fresh:?}"
    );
    assert!(
        fresh.contains(&Op::RevokeInfoKind(0)),
        "the retry writes the cell: {fresh:?}"
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a large
/// revoke delta writes at most one extend's allowance of cells —
/// the rest requeue for later extends instead of consuming the
/// whole service window ahead of every attach.
#[test]
fn revoke_paces_large_deltas_within_one_extend() {
    let fixture = SetFixture::new(4096);
    let mut harness = Harness::new(4096, None);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..200u32).map(EndpointId).collect(),
    };
    let receipt = harness.extend(revoke, &fixture.set);
    assert!(
        receipt.info_revoked <= 64,
        "one extend writes a bounded slice: {}",
        receipt.info_revoked
    );
    assert_eq!(
        receipt.info_revoked as usize + harness.book.pending_info_revoke.len(),
        200,
        "every staged endpoint writes or requeues"
    );
    assert!(
        !harness.book.pending_info_revoke.is_empty(),
        "the remainder waits for the next extend"
    );
    // The next extends drain the queue to completion.
    for _ in 0..4 {
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    assert!(
        harness.book.pending_info_revoke.is_empty(),
        "pacing finishes, never strands: {:?}",
        harness.book.pending_info_revoke.len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): no cell
/// write starts at or past the extend deadline — an expired window
/// requeues every staged endpoint with zero map writes.
#[test]
fn revoke_writes_nothing_past_the_extend_deadline() {
    let mut harness = Harness::new(4096, None);
    let mut delta = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..200u32).map(EndpointId).collect(),
    };
    let mut receipt = ExtendReceipt::default();
    let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    revoke_info_kinds(
        &mut harness.io,
        &mut harness.book,
        &mut delta,
        &mut receipt,
        expired,
    );
    assert_eq!(receipt.info_revoked, 0, "an expired window writes nothing");
    assert_eq!(receipt.info_revoke_failed, 0, "pacing is not failure");
    assert_eq!(
        harness.book.pending_info_revoke.len(),
        200,
        "every staged endpoint requeues"
    );
    assert!(
        harness.ops().is_empty(),
        "zero map writes past the deadline: {:?}",
        harness.ops()
    );
}

/// Keymeta Task 7 revocation fairness (spec §17.4, INV-2): 64
/// persistently failing cells must not starve a healthy endpoint —
/// an unattempted cell gets its turn instead of waiting behind the
/// same failures on every extend.
#[test]
fn revoke_fairness_healthy_cell_behind_persistent_failures() {
    let fixture = SetFixture::new(4096);
    let mut harness = Harness::new(4096, None);
    for failing in 0..64u32 {
        harness.io.fail_revokes.insert(failing);
    }
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..65u32).map(EndpointId).collect(),
    };
    let _ = harness.extend(revoke, &fixture.set);
    for _ in 0..2 {
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    let healthy_attempts = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::RevokeInfoKind(64)))
        .count();
    assert!(
        healthy_attempts >= 1,
        "the healthy cell gets a turn within three extends: {healthy_attempts} attempts, {:?}",
        harness.ops().len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a cell
/// whose initial lookup crosses the extend deadline writes nothing
/// past it — the cell requeues at its pending substep (pacing, not
/// failure) and the next extend resumes to clear it.
#[test]
fn revoke_deadline_crossed_mid_cell_yields_and_resumes() {
    let fixture = SetFixture::new(64);
    let mut harness = Harness::new(64, None);
    harness.io.slow_revoke_reads.insert(0);
    // A published cell, so the revoke needs the write the deadline
    // gates (a zero cell would complete on the lookup alone).
    harness.io.revoke_cells.insert(0, 1);
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0)],
    };
    // A generous window (no plausible scheduling stall trips the
    // attempt gate) with a far longer lookup, so the crossing is
    // established by construction.
    let tight = ExtendWindow::new(1024, Instant::now() + Duration::from_millis(50)).unwrap();
    let receipt = harness.extend_with_custody(revoke, &fixture.set, tight, &mut || Ok(()));
    assert_eq!(receipt.info_revoked, 0, "no cell clears past the deadline");
    assert_eq!(
        receipt.info_revoke_failed, 0,
        "a yield is pacing, not failure"
    );
    assert_eq!(
        harness.book.pending_info_revoke,
        std::collections::VecDeque::from([EndpointId(0)]),
        "the cell requeues at its pending substep"
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::WriteInfoKindCell(..))),
        "no zero-write starts past the crossed deadline: {:?}",
        harness.ops()
    );
    // The next extend resumes at the write: one more attempt clears.
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(receipt.info_revoked, 1, "the resume clears the cell");
    let attempts = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::RevokeInfoKind(0)))
        .count();
    assert_eq!(attempts, 2, "one yield plus one resume");
    let subops: Vec<Op> = harness
        .ops()
        .into_iter()
        .filter(|op| matches!(op, Op::ReadInfoKindCell(_) | Op::WriteInfoKindCell(..)))
        .collect();
    assert_eq!(
        subops,
        [
            Op::ReadInfoKindCell(0),
            Op::WriteInfoKindCell(0, 0),
            Op::ReadInfoKindCell(0),
        ],
        "the resume writes and reads back without redoing the lookup"
    );
}

/// Keymeta Task 7 info-return failure (spec §17.4, N4): a
/// deterministic (non-EMFILE) return refusal fails the endpoint
/// disclosed with its entry link retained. The usage entry keeps
/// recording in BPF, but every row naming the failed endpoint is
/// integrity evidence, never a witness
/// (`a_row_naming_a_failed_endpoint_is_integrity_not_a_witness`
/// pins the witness half).
#[test]
fn deterministic_info_return_refusal_fails_the_endpoint_with_links_retained() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(&mut fixture, "a.so", &[("C_GetTokenInfo", 0x1010)]);
    assert_eq!(delta_ids(&delta), [0]);
    let mut harness = Harness::new(64, None);
    harness.io.refuse_returns.insert(0);
    let receipt = harness.extend(delta, &fixture.set);
    assert!(receipt.attached.is_empty(), "nothing marks attached");
    assert_eq!(receipt.failed.len(), 1);
    assert_eq!(receipt.failed[0].id, EndpointId(0));
    assert!(
        receipt.failed[0].reason.contains("refused return"),
        "disclosed refusal: {:?}",
        receipt.failed[0]
    );
    assert!(
        receipt.failed[0].link_retained,
        "the entry link stays held: {:?}",
        receipt.failed[0]
    );
    assert!(
        harness.book.failed.contains_key(&0),
        "a failed endpoint's rows are integrity evidence"
    );
    assert_eq!(
        harness.io.log.lock().unwrap().live,
        1,
        "the entry link is retained"
    );
}

/// Keymeta Task 7 Multi retry (spec §17.4, N4): two deferred info
/// return groups retried in one extend keep distinct serials with
/// exact per-group link counts. Each return group carries its entry
/// group's serial (the `ReturnGroup` variant distinguishes custody),
/// so the second group's row never recounts the first group's links.
#[test]
fn multi_info_return_retry_keeps_distinct_serials_and_exact_links() {
    let mut fixture = SetFixture::new(64);
    let first = absorb_named(&mut fixture, "a.so", &[("C_GetInfo", 0x1000)]);
    let second = absorb_named(&mut fixture, "b.so", &[("C_GetTokenInfo", 0x1010)]);
    let mut both = first;
    both.append(second);
    assert_eq!(delta_ids(&both), [0, 1]);
    let mut harness = Harness::multi(64, None);
    harness.io.emfile_returns.insert(0);
    harness.io.emfile_returns.insert(1);
    let entry_receipt = harness.extend(both, &fixture.set);
    assert_eq!(entry_receipt.info_return_deferred, 2);
    assert_eq!(harness.book.info_return_pending.len(), 2);
    // Entry serials, keyed by object.
    let mut entry_serial = BTreeMap::new();
    for row in &entry_receipt.groups {
        entry_serial.insert(row.object, row.serial);
    }
    assert_eq!(entry_serial.len(), 2);
    // One retry extend links both return groups.
    harness.io.emfile_returns.clear();
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    let returns: Vec<&AttachGroup> = receipt
        .groups
        .iter()
        .filter(|row| row.program == "p11_info_return")
        .collect();
    assert_eq!(
        returns.len(),
        2,
        "both return groups link: {:?}",
        receipt.groups
    );
    let serials: BTreeSet<u32> = returns.iter().map(|row| row.serial).collect();
    assert_eq!(
        serials.len(),
        2,
        "distinct return serials: {:?}",
        receipt.groups
    );
    for row in returns {
        assert_eq!(row.links, 1, "exact per-group links: {row:?}");
        assert_eq!(
            entry_serial.get(&row.object),
            Some(&row.serial),
            "return group pairs with its entry group: {row:?}"
        );
    }
    harness.assert_group_invariants();
}

/// Keymeta Task 7 Multi retry (spec §17.4, N4): a retried return
/// group reports its surviving sites only — refused sites land in
/// `receipt.failed`, never in the group's members.
#[test]
fn multi_info_return_retry_reports_surviving_sites_only() {
    let mut fixture = SetFixture::new(64);
    let delta = absorb_named(
        &mut fixture,
        "a.so",
        &[("C_GetInfo", 0x1000), ("C_GetTokenInfo", 0x1010)],
    );
    assert_eq!(delta_ids(&delta), [0, 1]);
    let mut harness = Harness::multi(64, None);
    harness.io.emfile_returns.insert(0);
    harness.io.emfile_returns.insert(1);
    let receipt = harness.extend(delta, &fixture.set);
    assert_eq!(receipt.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    // The retry refuses endpoint 1's site: only endpoint 0 survives.
    harness.io.emfile_returns.clear();
    harness.io.refuse.insert(1);
    let receipt = harness.extend(TargetDelta::default(), &fixture.set);
    let returns: Vec<&AttachGroup> = receipt
        .groups
        .iter()
        .filter(|row| row.program == "p11_info_return")
        .collect();
    assert_eq!(
        returns.len(),
        1,
        "the surviving site keeps its row: {:?}",
        receipt.groups
    );
    assert_eq!(
        returns[0].members,
        vec![EndpointId(0)],
        "refused sites leave the members: {:?}",
        returns[0]
    );
    assert!(
        receipt
            .failed
            .iter()
            .any(|failed| failed.id == EndpointId(1)),
        "the refused site fails disclosed: {:?}",
        receipt.failed
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an expired
/// extend visits no pending info return — 4096 revoked Singles stay
/// queued with zero attach attempts instead of filtering the whole
/// revoked prefix past the deadline.
#[test]
fn expired_extend_visits_no_pending_info_return() {
    let mut fixture = SetFixture::new(4096);
    let entries: Vec<(&'static str, u64)> = (0..4096u32)
        .map(|n| ("C_GetTokenInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 4096);
    let mut harness = Harness::new(4096, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    // One extend admits 1024 entries: resubmit the deferred rest
    // until every return parks (re-parks re-count, so the queued
    // length — not the receipt sum — proves the setup).
    let mut unsubmitted = delta;
    for _ in 0..8 {
        if unsubmitted.endpoints.is_empty() {
            break;
        }
        let receipt = harness.extend(std::mem::take(&mut unsubmitted), &fixture.set);
        unsubmitted = receipt.deferred;
    }
    assert!(unsubmitted.endpoints.is_empty());
    assert_eq!(harness.book.info_return_pending.len(), 4096);
    // Revoke every endpoint, then retry under an expired window.
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..4096u32).map(EndpointId).collect(),
    };
    let expired = ExtendWindow::new(
        1024,
        Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
    )
    .unwrap();
    let ops_before = harness.ops().len();
    let _ = harness.extend_with_custody(revoke, &fixture.set, expired, &mut || Ok(()));
    assert_eq!(
        harness.book.info_return_pending.len(),
        4096,
        "an expired extend consumes no revoked prefix"
    );
    assert_eq!(
        harness.ops().len(),
        ops_before,
        "zero attach attempts past the deadline: {:?}",
        harness.ops().len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a Multi
/// return group larger than one extend's visit allowance filters a
/// bounded prefix and requeues with its progress — no whole-group
/// scan — and a revocation staged before the resume drops its site
/// at publication instead of linking it.
#[test]
fn multi_info_return_filter_yields_and_revalidates_across_extends() {
    // Eighty sites ride one return link (past one extend's visit
    // allowance, inside one link's 96-site cap).
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..80u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 80);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    // One retry extend filters a bounded prefix and requeues the
    // group: nothing links yet and no site is lost.
    harness.io.emfile_returns.clear();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the interrupted group requeues instead of scanning whole"
    );
    let (sites, validated) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites, 80, "every site survives the interruption");
    assert_eq!(validated, 64, "the filter resumes after its bounded prefix");
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links before its filter completes: {:?}",
        harness.group_ops()
    );
    // A revocation staged before the resume drops its site: the
    // resumed filter revalidates against the staged set.
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(0)],
    };
    let _ = harness.extend(revoke, &fixture.set);
    for _ in 0..4 {
        if harness.book.info_return_pending.is_empty() {
            break;
        }
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the resumed filter completes instead of stranding the group"
    );
    let returns: Vec<Vec<u32>> = harness
        .group_ops()
        .into_iter()
        .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids))
        .collect();
    assert_eq!(
        returns.len(),
        1,
        "one return group links after the resume: {returns:?}"
    );
    assert_eq!(
        returns[0].len(),
        79,
        "the revoked site never links: {:?}",
        returns[0].len()
    );
    assert!(
        !returns[0].contains(&0),
        "the revoked site drops at publication: {:?}",
        returns[0]
    );
    assert!(
        !harness
            .ops()
            .iter()
            .any(|op| matches!(op, Op::PublishInfoKind(0, _))),
        "no kind publishes for the revoked site"
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an expired
/// retry moves no pending queue storage — 4096 queued Singles keep
/// their backing buffers with zero attach attempts, not a whole-queue
/// copy to different storage preserving order.
#[test]
fn expired_retry_moves_no_pending_queue_storage() {
    let mut fixture = SetFixture::new(4096);
    let entries: Vec<(&'static str, u64)> = (0..4096u32)
        .map(|n| ("C_GetTokenInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 4096);
    let mut harness = Harness::new(4096, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let mut unsubmitted = delta;
    for _ in 0..8 {
        if unsubmitted.endpoints.is_empty() {
            break;
        }
        let receipt = harness.extend(std::mem::take(&mut unsubmitted), &fixture.set);
        unsubmitted = receipt.deferred;
    }
    assert!(unsubmitted.endpoints.is_empty());
    assert_eq!(harness.book.info_return_pending.len(), 4096);
    let first_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    let last_before = match &harness.book.info_return_pending[4095] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    let (front_before, back_before) = harness.book.info_return_pending.as_slices();
    let front_ptr_before = front_before.as_ptr() as usize;
    let back_ptr_before = back_before.as_ptr() as usize;
    let front_len_before = front_before.len();
    let back_len_before = back_before.len();
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..4096u32).map(EndpointId).collect(),
    };
    let expired = ExtendWindow::new(
        1024,
        Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
    )
    .unwrap();
    let ops_before = harness.ops().len();
    let _ = harness.extend_with_custody(revoke, &fixture.set, expired, &mut || Ok(()));
    assert_eq!(
        harness.book.info_return_pending.len(),
        4096,
        "an expired retry consumes no revoked prefix"
    );
    assert_eq!(
        harness.ops().len(),
        ops_before,
        "zero attach attempts past the deadline"
    );
    let (front_after, back_after) = harness.book.info_return_pending.as_slices();
    assert_eq!(
        front_after.as_ptr() as usize,
        front_ptr_before,
        "the expired retry moves no front backing storage"
    );
    assert_eq!(
        back_after.as_ptr() as usize,
        back_ptr_before,
        "the expired retry moves no back backing storage"
    );
    assert_eq!(
        (front_after.len(), back_after.len()),
        (front_len_before, back_len_before),
        "the expired retry keeps both backing slices"
    );
    let first_after = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    let last_after = match &harness.book.info_return_pending[4095] {
        InfoReturnPending::Singles(endpoint) => endpoint.id.0,
        InfoReturnPending::Multi { .. } => panic!("Singles stay Singles"),
    };
    assert_eq!(
        (first_after, last_after),
        (first_before, last_before),
        "the expired retry preserves queue order without moving storage"
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a Multi
/// yield keeps its site storage across extends — an 80-site group
/// past one extend's visit allowance resumes in place with its
/// unvisited suffix uncopied, not rebuilt into a new vector.
#[test]
fn multi_yield_keeps_site_storage_without_copying_unvisited() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..80u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 80);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let sites_ptr_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { sites, .. } => sites.as_ptr() as usize,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    harness.io.emfile_returns.clear();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the interrupted group requeues instead of scanning whole"
    );
    let (sites_len, validated, sites_ptr_after) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated, sites.as_ptr() as usize),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites_len, 80, "every site survives the interruption");
    assert_eq!(validated, 64, "the filter resumes after its bounded prefix");
    assert_eq!(
        sites_ptr_after, sites_ptr_before,
        "the yield keeps the same site storage instead of copying unvisited sites"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links before its filter completes: {:?}",
        harness.group_ops()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an EMFILE
/// after a completed Multi filter keeps the original site storage —
/// a 32-site group (within one extend's visit allowance) that
/// filters fully and then meets exhausted descriptors requeues its
/// original vector, cursor and mask, not a rebuilt survivors-only
/// copy — and links once descriptors free.
#[test]
fn multi_emfile_after_full_validation_keeps_original_site_storage() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..32u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 32);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let sites_ptr_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { sites, .. } => sites.as_ptr() as usize,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    // The filter completes (32 visits, within the 64 allowance) and
    // the attach meets EMFILE: the group requeues instead of linking.
    let second = harness.extend(TargetDelta::default(), &fixture.set);
    assert_eq!(second.info_return_deferred, 1);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the EMFILE group requeues instead of dropping"
    );
    let (sites_len, validated, sites_ptr_after) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated, sites.as_ptr() as usize),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites_len, 32, "every site survives the EMFILE");
    assert_eq!(validated, 32, "the completed filter stays complete");
    assert_eq!(
        sites_ptr_after, sites_ptr_before,
        "the EMFILE keeps the original site storage instead of a survivors-only copy"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links on EMFILE: {:?}",
        harness.group_ops()
    );
    // Descriptors free: the requeued original links once.
    harness.io.emfile_returns.clear();
    let _ = harness.extend(TargetDelta::default(), &fixture.set);
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the requeued group completes instead of stranding"
    );
    let returns: Vec<Vec<u32>> = harness
        .group_ops()
        .into_iter()
        .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids))
        .collect();
    assert_eq!(returns.len(), 1, "one return group links: {returns:?}");
    assert_eq!(
        returns[0].len(),
        32,
        "every site links: {:?}",
        returns[0].len()
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): a new
/// epoch with many excluded sites charges each excluded index —
/// a 96-site group with 64 revoked sites that meets one more
/// revocation revalidates a bounded prefix (the 64 excluded) and
/// requeues, instead of walking all 96 indexes on 32 set lookups.
#[test]
fn multi_epoch_change_with_many_excluded_charges_each_site() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..96u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 96);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    harness.io.emfile_returns.clear();
    // Sixty-four revocations: the next filter visits and excludes
    // them, spending its whole allowance and requeueing.
    let revoke = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: (0..64u32).map(EndpointId).collect(),
    };
    let _ = harness.extend(revoke, &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the interrupted filter requeues"
    );
    let validated = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { validated, .. } => *validated,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(validated, 64, "the filter resumes after its bounded prefix");
    // One more revocation bumps the epoch: the 64 excluded indexes
    // still cost visits, so the rebuild yields again instead of
    // completing on 32 set lookups.
    let bump = TargetDelta {
        endpoints: vec![],
        objects: vec![],
        info_revoked: vec![EndpointId(64)],
    };
    let _ = harness.extend(bump, &fixture.set);
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the epoch rebuild yields on its excluded prefix instead of scanning whole"
    );
    let validated = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { validated, .. } => *validated,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(validated, 64, "each excluded index spends one visit credit");
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links before the rebuild completes: {:?}",
        harness.group_ops()
    );
    // The rebuild finishes over the next extends and links only the
    // survivors (65..95).
    for _ in 0..4 {
        if harness.book.info_return_pending.is_empty() {
            break;
        }
        let _ = harness.extend(TargetDelta::default(), &fixture.set);
    }
    assert!(
        harness.book.info_return_pending.is_empty(),
        "the rebuild completes instead of stranding the group"
    );
    let returns: Vec<Vec<u32>> = harness
        .group_ops()
        .into_iter()
        .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids))
        .collect();
    assert_eq!(returns.len(), 1, "one return group links: {returns:?}");
    assert_eq!(
        returns[0].len(),
        31,
        "only survivors link: {:?}",
        returns[0].len()
    );
    assert!(
        returns[0].iter().all(|id| *id >= 65),
        "no revoked site links: {:?}",
        returns[0]
    );
}

/// Keymeta Task 7 revocation pacing (spec §17.4, INV-2): an expiry
/// just after the final Multi validation keeps the original site
/// storage — the 33rd lookup completes a 32-site filter and the
/// clock crosses the deadline before native work, so the group
/// requeues its original vector, cursor and mask with no
/// whole-group scan or copy.
#[test]
fn multi_expiry_after_final_validation_keeps_original_site_storage() {
    let mut fixture = SetFixture::new(128);
    let entries: Vec<(&'static str, u64)> = (0..32u32)
        .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
        .collect();
    let delta = absorb_named(&mut fixture, "a.so", &entries);
    assert_eq!(delta.endpoints.len(), 32);
    let mut harness = Harness::multi(128, None);
    for endpoint in &delta.endpoints {
        harness.io.emfile_returns.insert(endpoint.id.0);
    }
    let first = harness.extend(delta, &fixture.set);
    assert_eq!(first.info_return_deferred, 1);
    assert_eq!(harness.book.info_return_pending.len(), 1);
    let sites_ptr_before = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi { sites, .. } => sites.as_ptr() as usize,
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    harness.io.emfile_returns.clear();
    // A scripted clock: wide through the entry gate, the queue gate
    // and all 32 site visits (34 reads), expired at the post-filter
    // recheck before native work.
    let deadline = Instant::now() + Duration::from_secs(30);
    let wide = deadline.checked_sub(Duration::from_secs(1)).unwrap();
    let expired = deadline.checked_add(Duration::from_secs(1)).unwrap();
    let mut calls = 0usize;
    let mut scripted = || {
        calls += 1;
        if calls <= 34 { wide } else { expired }
    };
    let mut receipt = ExtendReceipt::default();
    retry_info_returns(
        &mut harness.io,
        &harness.targets,
        &mut harness.links,
        &mut harness.book,
        &mut receipt,
        deadline,
        &mut scripted,
    );
    assert_eq!(
        harness.book.info_return_pending.len(),
        1,
        "the expired post-filter requeues instead of dropping"
    );
    let (sites_len, validated, sites_ptr_after) = match &harness.book.info_return_pending[0] {
        InfoReturnPending::Multi {
            sites, validated, ..
        } => (sites.len(), *validated, sites.as_ptr() as usize),
        InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
    };
    assert_eq!(sites_len, 32, "every site survives the expiry");
    assert_eq!(validated, 32, "the completed filter stays complete");
    assert_eq!(
        sites_ptr_after, sites_ptr_before,
        "the expiry keeps the original site storage instead of scanning and copying survivors"
    );
    assert!(
        !harness
            .group_ops()
            .iter()
            .any(|(program, _)| *program == "p11_info_return"),
        "no return group links past the deadline: {:?}",
        harness.group_ops()
    );
}

/// Keymeta Task 7 INFO service (spec §17.4): the inventory session
/// drains the INFO ring alongside DISCOVERY with the same bounded
/// quantum shape (positive record bound, deadline, no read-ahead,
/// exact consumed-but-undelivered evidence on dispatch failure).
#[test]
fn info_drain_service_dispatches_bounded_quantums() {
    use super::super::activation::{
        InfoItem, InventoryInfoDispatchFailure, service_inventory_info_with,
    };
    use std::collections::VecDeque;
    let one = [1u8; 176];
    let two = [2u8; 176];
    let mut feeder = VecDeque::from([InfoItem::Record(one), InfoItem::Record(two)]);
    let mut seen = Vec::new();
    let service = service_inventory_info_with(
        16,
        Instant::now() + Duration::from_secs(30),
        || Ok(feeder.pop_front()),
        |record: [u8; 176]| {
            seen.push(record);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(service.dispatched, 2);
    assert!(!service.record_bound_reached && !service.deadline_reached);
    assert_eq!(seen, [one, two]);
    // A malformed record bails with exact evidence, like DISCOVERY.
    let mut feeder = VecDeque::from([InfoItem::Record(one), InfoItem::Malformed]);
    let failure = service_inventory_info_with(
        16,
        Instant::now() + Duration::from_secs(30),
        || Ok(feeder.pop_front()),
        |_record: [u8; 176]| Ok(()),
    )
    .unwrap_err();
    let InventoryInfoDispatchFailure {
        record, dispatched, ..
    } = failure;
    assert_eq!(dispatched, 1);
    assert!(record.is_none(), "malformed carries no record");
    // A zero record bound refuses without dequeuing.
    let mut feeder = VecDeque::from([InfoItem::Record(one)]);
    assert!(
        service_inventory_info_with(
            0,
            Instant::now() + Duration::from_secs(30),
            || { Ok(feeder.pop_front()) },
            |_record: [u8; 176]| Ok(())
        )
        .is_err()
    );
    assert_eq!(feeder.len(), 1, "nothing dequeued");
}

/// Keymeta Task 7 drain errors (spec §17.4): a malformed frame
/// counts as malformed with no failure, while a dequeue (ring-read)
/// error surfaces as a batch failure with the error text — a
/// failing INFO ring never hides behind the malformed count.
#[test]
fn info_drain_distinguishes_malformed_frames_from_dequeue_errors() {
    use super::super::activation::InfoItem;
    use std::collections::VecDeque;
    let window = || ReadWindow::new(16, Instant::now() + Duration::from_secs(30)).unwrap();
    let mut feeder = VecDeque::from([InfoItem::Record([7u8; 176]), InfoItem::Malformed]);
    let (records, malformed, failure, complete) =
        drain_info_quantum(window(), || Ok(feeder.pop_front()));
    assert_eq!(records, [[7u8; 176]]);
    assert_eq!(malformed, 1, "the malformed frame counts once");
    assert_eq!(failure, None, "no failure on a malformed frame");
    assert!(!complete, "a malformed stop never completes the drain");
    let (records, malformed, failure, complete) = drain_info_quantum(window(), || {
        Err::<Option<InfoItem>, _>(anyhow::anyhow!("ring read broke"))
    });
    assert!(records.is_empty());
    assert_eq!(malformed, 0, "a dequeue error is not malformed");
    assert!(
        failure
            .as_deref()
            .unwrap_or_default()
            .contains("ring read broke"),
        "the error text survives: {failure:?}"
    );
    assert!(!complete, "a dequeue error never completes the drain");
    // A drain to empty completes.
    let mut feeder = VecDeque::from([InfoItem::Record([7u8; 176])]);
    let (records, malformed, failure, complete) =
        drain_info_quantum(window(), || Ok(feeder.pop_front()));
    assert_eq!(records, [[7u8; 176]]);
    assert_eq!((malformed, failure, complete), (0, None, true));
    // A record bound stops the drain early: incomplete, with records
    // still pending.
    let mut feeder = VecDeque::from([InfoItem::Record([7u8; 176]), InfoItem::Record([8u8; 176])]);
    let bound = ReadWindow::new(1, Instant::now() + Duration::from_secs(30)).unwrap();
    let (records, _, _, complete) = drain_info_quantum(bound, || Ok(feeder.pop_front()));
    assert_eq!(records, [[7u8; 176]]);
    assert!(!complete, "a bound stop never completes the drain");
    assert_eq!(feeder.len(), 1, "one record still pends");
}

/// One INFO quantum's scripted native source: counts dequeues and
/// counter reads, and optionally sleeps through the window on its
/// first dequeue (the cooperative slice expiring mid-drain).
struct CountingInfoSource {
    dequeues: usize,
    produced_calls: std::cell::Cell<usize>,
    evidence_calls: std::cell::Cell<usize>,
    sleep_on_first_dequeue: Duration,
}

impl CountingInfoSource {
    fn idle() -> Self {
        Self {
            dequeues: 0,
            produced_calls: std::cell::Cell::new(0),
            evidence_calls: std::cell::Cell::new(0),
            sleep_on_first_dequeue: Duration::ZERO,
        }
    }
}

impl super::InfoQuantumSource for CountingInfoSource {
    fn dequeue_info(&mut self) -> Result<Option<super::super::activation::InfoItem>> {
        self.dequeues += 1;
        if self.dequeues == 1 && !self.sleep_on_first_dequeue.is_zero() {
            std::thread::sleep(self.sleep_on_first_dequeue);
        }
        Ok(None)
    }
    fn info_produced(&self) -> Option<Result<u64, String>> {
        self.produced_calls.set(self.produced_calls.get() + 1);
        Some(Ok(9))
    }
    fn info_evidence(
        &self,
        _deadline: Instant,
    ) -> Option<super::super::activation::InfoEvidenceRead> {
        self.evidence_calls.set(self.evidence_calls.get() + 1);
        Some(super::super::activation::InfoEvidenceRead::Done(Ok([
            1, 0, 0, 0, 0,
        ])))
    }
}

/// Keymeta Task 7 stop window (spec §17.4): a quantum whose window
/// already expired reads nothing — no dequeue, no produced
/// counter, no evidence cells — and stages incomplete, so the
/// terminal cut reports the expired window instead of a clean cut
/// over unread counters.
#[test]
fn info_quantum_with_an_expired_window_reads_no_counters() {
    let mut book = test_book(8, 16, None);
    let expired = ReadWindow::new(
        16,
        Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
    )
    .unwrap();
    let mut source = CountingInfoSource::idle();
    let batch = service_info_quantum(&mut book, expired, &mut source);
    assert_eq!(source.dequeues, 0, "no dequeue starts past the window");
    assert_eq!(
        source.produced_calls.get(),
        0,
        "no produced read starts past the window"
    );
    assert_eq!(
        source.evidence_calls.get(),
        0,
        "no evidence read starts past the window"
    );
    assert!(!batch.complete, "the expired window stages incomplete");
}

/// Keymeta Task 7 stop window (spec §17.4): a cooperative quantum
/// whose slice deadline passes during the dequeue still reads no
/// counters past it — the last observation stages incomplete with
/// the records it already drained.
#[test]
fn info_quantum_with_a_deadline_crossed_during_dequeue_reads_no_counters() {
    let mut book = test_book(8, 16, None);
    // A generous window (no plausible scheduling stall trips the
    // pre-drain check) with a far longer first dequeue, so the
    // deadline crossing is established by construction.
    let window = ReadWindow::new(16, Instant::now() + Duration::from_millis(100)).unwrap();
    let mut source = CountingInfoSource {
        sleep_on_first_dequeue: Duration::from_millis(300),
        ..CountingInfoSource::idle()
    };
    let batch = service_info_quantum(&mut book, window, &mut source);
    assert_eq!(source.dequeues, 1, "the drain started inside the window");
    assert_eq!(
        source.produced_calls.get(),
        0,
        "no produced read starts past the crossed deadline"
    );
    assert_eq!(
        source.evidence_calls.get(),
        0,
        "no evidence read starts past the crossed deadline"
    );
    assert!(
        !batch.complete,
        "the crossed window stages incomplete, never a clean cut"
    );
}

/// A source whose evidence read mimics the production four-lookup
/// loop: it records each cell start and crosses the window deadline
/// inside the first cell, so a conforming quantum starts no further
/// cell past it.
struct CellCrossingInfoSource {
    cell_starts: std::cell::RefCell<Vec<usize>>,
    sleep_in_first_cell: Duration,
}

impl super::InfoQuantumSource for CellCrossingInfoSource {
    fn dequeue_info(&mut self) -> Result<Option<super::super::activation::InfoItem>> {
        Ok(None)
    }
    fn info_produced(&self) -> Option<Result<u64, String>> {
        Some(Ok(9))
    }
    fn info_evidence(
        &self,
        deadline: Instant,
    ) -> Option<super::super::activation::InfoEvidenceRead> {
        // The production loop issues five native lookups, each gated
        // on the window; this mimic records the same shape so the
        // twin pins the per-cell gating.
        for cell in 0..5 {
            if Instant::now() >= deadline {
                return Some(super::super::activation::InfoEvidenceRead::Yielded);
            }
            self.cell_starts.borrow_mut().push(cell);
            if cell == 0 {
                std::thread::sleep(self.sleep_in_first_cell);
            }
        }
        Some(super::super::activation::InfoEvidenceRead::Done(Ok([
            1, 0, 0, 0, 0,
        ])))
    }
}

/// Keymeta Task 7 stop window (spec §17.4): a quantum whose window
/// deadline passes inside the first evidence lookup starts no
/// further evidence cell — each of the five native lookups gates on
/// the window — and stages incomplete instead of a clean cut over a
/// partially read group.
#[test]
fn info_evidence_deadline_crossed_mid_first_cell_starts_no_further_cell() {
    let mut book = test_book(8, 16, None);
    // A generous window (no plausible scheduling stall trips the
    // pre-evidence check) with a far longer first cell, so the
    // crossing is established by construction.
    let window = ReadWindow::new(16, Instant::now() + Duration::from_millis(100)).unwrap();
    let mut source = CellCrossingInfoSource {
        cell_starts: std::cell::RefCell::new(Vec::new()),
        sleep_in_first_cell: Duration::from_millis(300),
    };
    let batch = service_info_quantum(&mut book, window, &mut source);
    assert_eq!(
        *source.cell_starts.borrow(),
        [0],
        "no evidence cell starts at or past the crossed deadline"
    );
    assert!(
        !batch.complete,
        "the mid-evidence crossing stages incomplete, never a clean cut"
    );
}

/// Keymeta Task 7 ring cross-check (spec §17.4): the drain compares
/// produced vs consumed per quantum, never a silent drop. Loss is
/// derived, so submitted-but-undrained records read as provisional
/// loss until the next quantum drains them; regressing counters
/// retain the prior triple.
#[test]
fn info_ring_accounting_counts_produced_minus_consumed_per_quantum() {
    let mut accounting = InfoRingAccounting::default();
    accounting.note_info_quantum(5, 5);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (5, 5, 0)
    );
    accounting.note_info_quantum(9, 7);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (9, 7, 2)
    );
    // The next quantum drains the backlog: derived loss recovers to
    // zero instead of sticking at the provisional count.
    accounting.note_info_quantum(12, 12);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (12, 12, 0)
    );
    // A regressing produced read retains the whole prior triple.
    accounting.note_info_quantum(11, 12);
    assert_eq!(
        (accounting.produced, accounting.consumed, accounting.loss),
        (12, 12, 0)
    );
}

/// Keymeta Task 7 evidence (spec §17.4, never silent): each quantum
/// reports the INFO_EVIDENCE deltas since the last one. A failed
/// cell read reports its cause and keeps the last cells, so the
/// next success reports the full delta; P0 (no reading) reports
/// zero deltas with no error.
#[test]
fn info_evidence_deltas_span_failures_and_p0() {
    let mut book = test_book(8, 16, None);
    let quantum = |book: &mut CaptureBook, evidence: Option<Result<[u64; 5], String>>| {
        book.finish_info_quantum(Vec::new(), 0, None, true, None, evidence)
    };
    let first = quantum(&mut book, Some(Ok([2, 1, 0, 3, 0])));
    assert_eq!(first.evidence_delta, [2, 1, 0, 3, 0]);
    assert!(first.evidence_error.is_none());
    let second = quantum(&mut book, Some(Ok([2, 4, 1, 3, 0])));
    assert_eq!(second.evidence_delta, [0, 3, 1, 0, 0]);
    assert!(second.evidence_error.is_none());
    let failed = quantum(&mut book, Some(Err("cells broke".into())));
    assert_eq!(failed.evidence_delta, [0; 5]);
    assert_eq!(failed.evidence_error.as_deref(), Some("cells broke"));
    // The failed read kept the last cells: the next success reports
    // everything since the second quantum.
    let third = quantum(&mut book, Some(Ok([5, 4, 1, 4, 0])));
    assert_eq!(third.evidence_delta, [3, 0, 0, 1, 0]);
    assert!(third.evidence_error.is_none());
    // P0: no reading, zero deltas, no error.
    let mut p0 = test_book(8, 16, None);
    let idle = quantum(&mut p0, None);
    assert_eq!(idle.evidence_delta, [0; 5]);
    assert!(idle.evidence_error.is_none());
}

/// Keymeta Task 7 INFO ring loss (spec §17.4): a reserve failure on
/// the INFO ring lands in the fifth evidence cell — the quantum
/// differences it like the others — while the lifecycle ring-loss
/// count and custody stay untouched. Control: a risen discovery
/// counter still demotes, so the quiet above is the routing, not a
/// deaf twin.
#[test]
fn info_ring_loss_routes_to_evidence_not_lifecycle() {
    let mut book = test_book(8, 16, None);
    let batch =
        book.finish_info_quantum(Vec::new(), 0, None, true, None, Some(Ok([0, 0, 0, 0, 7])));
    assert_eq!(batch.evidence_delta, [0, 0, 0, 0, 7]);
    assert_eq!(book.ring_loss, 0);
    assert!(book.lifecycle_lost.is_none());
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([0; 5]),
        ..CaptureHealth::default()
    });
    assert!(book.lifecycle_lost.is_none());
    // Control: the lifecycle machinery still hears discovery loss.
    book.observe_lifecycle(&CaptureHealth {
        discovery_counters: Some([3, 0, 0, 0, 0]),
        ..CaptureHealth::default()
    });
    assert!(book.lifecycle_lost.is_some());
    assert_eq!(book.ring_loss, 3);
}

/// Keymeta Task 7 retry bound (spec §17.4, INV-2): one table over
/// the Singles retry's visit accounting. Every row parks through
/// the real extend path, drives `retry_info_returns` directly with
/// a counting clock, and pins the visits spent, the clock samples
/// spent, the yield point and the outcome: a clean link, a
/// pre-work expiry that touches nothing, an EMFILE head that
/// re-parks and stops, and
/// the allowance spent at the 65th pop.
#[test]
fn info_retry_budget_table_pins_singles_charges_and_yields() {
    use std::cell::Cell;
    // Park `count` info endpoints as Singles (EMFILE, then
    // cleared): the harness holds that many pendings. The fixture
    // stays alive beside the harness: dropping it deletes the temp
    // provider files and the pin check fails the retry.
    fn park_singles(count: u32) -> (SetFixture, Harness) {
        let mut fixture = SetFixture::new(128);
        let entries: Vec<(&'static str, u64)> = (0..count)
            .map(|n| ("C_GetTokenInfo", 0x1000 + u64::from(n) * 0x10))
            .collect();
        let delta = absorb_named(&mut fixture, "a.so", &entries);
        assert_eq!(delta.endpoints.len(), count as usize);
        let mut harness = Harness::new(128, None);
        for endpoint in &delta.endpoints {
            harness.io.emfile_returns.insert(endpoint.id.0);
        }
        let first = harness.extend(delta, &fixture.set);
        assert_eq!(first.info_return_deferred, u64::from(count));
        assert_eq!(harness.book.info_return_pending.len(), count as usize);
        match &harness.book.info_return_pending[0] {
            InfoReturnPending::Singles(parked) => assert!(
                parked.info_kind.is_some(),
                "a parked Single keeps its info kind"
            ),
            InfoReturnPending::Multi { .. } => panic!("Singles park as Singles"),
        }
        harness.io.emfile_returns.clear();
        (fixture, harness)
    }
    // (parked, expired, emfile_head, expect_linked, expect_pending,
    // expect_visits, expect_calls): the full Singles bound matrix.
    for (
        parked,
        expired,
        emfile_head,
        expect_linked,
        expect_pending,
        expect_visits,
        expect_calls,
    ) in [
        (1u32, false, false, 1usize, 0usize, 1usize, 2usize),
        (1, true, false, 0, 1, 0, 1),
        (2, false, true, 0, 2, 1, 2),
        (65, false, false, 64, 1, 64, 66),
    ] {
        let (_fixture, mut harness) = park_singles(parked);
        if emfile_head {
            harness.io.emfile_returns.insert(0);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let fixed = if expired {
            deadline + Duration::from_secs(1)
        } else {
            deadline - Duration::from_secs(1)
        };
        let calls = Cell::new(0usize);
        let mut clock = || {
            calls.set(calls.get() + 1);
            fixed
        };
        let mut receipt = ExtendReceipt::default();
        let visits = retry_info_returns(
            &mut harness.io,
            &harness.targets,
            &mut harness.links,
            &mut harness.book,
            &mut receipt,
            deadline,
            &mut clock,
        );
        assert_eq!(
            visits, expect_visits,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: visits"
        );
        let linked = harness
            .ops()
            .iter()
            .filter(|op| matches!(op, Op::Return(_)))
            .count();
        assert_eq!(
            linked,
            expect_linked,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: links (failed={:?} pending={} refused={})",
            receipt.failed,
            harness.book.info_return_pending.len(),
            harness.book.info_return_refused
        );
        assert_eq!(
            harness.book.info_return_pending.len(),
            expect_pending,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: pendings"
        );
        assert_eq!(
            calls.get(),
            expect_calls,
            "row parked={parked} expired={expired} emfile_head={emfile_head}: clock samples"
        );
    }
}

/// Keymeta Task 7 retry bound (spec §17.4, INV-2): one table over
/// the Multi retry's visit accounting. Every row parks one group
/// through the real extend path, drives `retry_info_returns`
/// directly with a counting clock, and pins the visits spent, the
/// clock samples spent, the yield point and the storage outcome:
/// a clean link,
/// a 96-site filter yielding at the 64-visit allowance with its
/// storage in place, revoked sites spending visits without
/// linking, and a post-filter expiry requeueing the original
/// vector, cursor and mask.
#[test]
fn info_retry_budget_table_pins_multi_charges_and_yields() {
    use std::cell::Cell;
    // Park one Multi group of `count` sites (EMFILE, then
    // cleared): the harness holds that one pending group. The
    // fixture stays alive beside the harness (see park_singles).
    fn park_multi(count: u32) -> (SetFixture, Harness) {
        let mut fixture = SetFixture::new(128);
        let entries: Vec<(&'static str, u64)> = (0..count)
            .map(|n| ("C_GetInfo", 0x1000 + u64::from(n) * 0x10))
            .collect();
        let delta = absorb_named(&mut fixture, "a.so", &entries);
        assert_eq!(delta.endpoints.len(), count as usize);
        let mut harness = Harness::multi(128, None);
        for endpoint in &delta.endpoints {
            harness.io.emfile_returns.insert(endpoint.id.0);
        }
        let first = harness.extend(delta, &fixture.set);
        assert_eq!(first.info_return_deferred, 1);
        assert_eq!(harness.book.info_return_pending.len(), 1);
        harness.io.emfile_returns.clear();
        (fixture, harness)
    }
    fn pending_sites(harness: &Harness) -> (usize, usize, usize) {
        match &harness.book.info_return_pending[0] {
            InfoReturnPending::Multi {
                sites, validated, ..
            } => (sites.len(), *validated, sites.as_ptr() as usize),
            InfoReturnPending::Singles(_) => panic!("a Multi group stays a Multi group"),
        }
    }
    struct Row {
        sites: u32,
        revoke: &'static [u32],
        expire_after_filter: bool,
        expect_linked: usize,
        expect_pending: usize,
        expect_validated: Option<usize>,
        expect_visits: usize,
        expect_calls: usize,
    }
    for row in [
        Row {
            sites: 3,
            revoke: &[],
            expire_after_filter: false,
            expect_linked: 3,
            expect_pending: 0,
            expect_validated: None,
            expect_visits: 3,
            expect_calls: 6,
        },
        Row {
            sites: 96,
            revoke: &[],
            expire_after_filter: false,
            expect_linked: 0,
            expect_pending: 1,
            expect_validated: Some(64),
            expect_visits: 64,
            expect_calls: 66,
        },
        Row {
            sites: 4,
            revoke: &[0, 2],
            expire_after_filter: false,
            expect_linked: 2,
            expect_pending: 0,
            expect_validated: None,
            expect_visits: 4,
            expect_calls: 7,
        },
        Row {
            sites: 5,
            revoke: &[],
            expire_after_filter: true,
            expect_linked: 0,
            expect_pending: 1,
            expect_validated: Some(5),
            expect_visits: 5,
            expect_calls: 8,
        },
    ] {
        let (_fixture, mut harness) = park_multi(row.sites);
        for endpoint in row.revoke {
            harness.book.info_revoked.insert(*endpoint);
        }
        let ptr_before = pending_sites(&harness).2;
        let deadline = Instant::now() + Duration::from_secs(30);
        let wide = deadline - Duration::from_secs(1);
        let expired = deadline + Duration::from_secs(1);
        // Wide through the pre-work check, the queue gate and every
        // site visit, then expired at the post-filter recheck: the
        // group requeues instead of attaching.
        let wide_reads = 2 + row.sites as usize;
        let calls = Cell::new(0usize);
        let mut clock = || {
            calls.set(calls.get() + 1);
            if row.expire_after_filter && calls.get() > wide_reads {
                expired
            } else {
                wide
            }
        };
        let mut receipt = ExtendReceipt::default();
        let visits = retry_info_returns(
            &mut harness.io,
            &harness.targets,
            &mut harness.links,
            &mut harness.book,
            &mut receipt,
            deadline,
            &mut clock,
        );
        assert_eq!(
            visits, row.expect_visits,
            "row sites={} revoke={:?}: visits",
            row.sites, row.revoke
        );
        let returns: Vec<usize> = harness
            .group_ops()
            .into_iter()
            .filter_map(|(program, ids)| (program == "p11_info_return").then_some(ids.len()))
            .collect();
        assert_eq!(
            returns.iter().sum::<usize>(),
            row.expect_linked,
            "row sites={} revoke={:?}: linked members",
            row.sites,
            row.revoke
        );
        assert_eq!(
            harness.book.info_return_pending.len(),
            row.expect_pending,
            "row sites={} revoke={:?}: pendings",
            row.sites,
            row.revoke
        );
        if let Some(validated) = row.expect_validated {
            let (len, at, ptr_after) = pending_sites(&harness);
            assert_eq!(
                len, row.sites as usize,
                "row sites={}: survivors",
                row.sites
            );
            assert_eq!(at, validated, "row sites={}: cursor", row.sites);
            assert_eq!(
                ptr_after, ptr_before,
                "row sites={}: the yield keeps the original site storage",
                row.sites
            );
        }
        assert_eq!(
            calls.get(),
            row.expect_calls,
            "row sites={} revoke={:?}: clock samples",
            row.sites,
            row.revoke
        );
    }
}

/// Keymeta Task 7 retry bound (spec §17.4, INV-2): the retry
/// consults one budget owner — a queue-gate poll, an unconditional
/// post-gate charge, an atomic filter visit and a window-only
/// recheck — and no raw allowance or clock comparison remains in
/// its body. Six scattered rounds preceded this owner; the pin
/// fails any seventh.
#[test]
fn info_retry_bound_has_one_owner() {
    fn body_of(source: &str) -> &str {
        source
            .split_once("fn retry_info_returns<")
            .expect("retry_info_returns exists")
            .1
            .split_once("\n}")
            .expect("retry_info_returns ends")
            .0
    }
    fn is_code(line: &str) -> bool {
        !line.trim_start().starts_with("//")
    }
    fn contract(body: &str) -> bool {
        let code: Vec<&str> = body.lines().filter(|line| is_code(line)).collect();
        let has = |needle: &str| code.iter().any(|line| line.contains(needle));
        has("budget.poll()")
            && has("budget.charge()")
            && has("budget.visit()")
            && has("budget.window_open()")
            && !code.iter().any(|line| line.contains("remaining"))
            && !code.iter().any(|line| line.contains("now()"))
    }
    let source = include_str!("../capture.rs");
    let body = body_of(source).to_string();
    assert!(
        contract(&body),
        "retry_info_returns must consult one budget owner with no raw bound checks"
    );
    // A reintroduced raw allowance check must fail.
    let tail = body.replacen("budget.poll()", "budget.poll() || remaining == 0", 1);
    assert!(!contract(&tail), "a scattered allowance check");
    // A reintroduced raw clock check must fail.
    let tail = body.replacen(
        "budget.window_open()",
        "budget.window_open() && now() < deadline",
        1,
    );
    assert!(!contract(&tail), "a scattered clock check");
    // A bypassed filter visit must fail.
    let tail = body.replace("budget.visit()", "true");
    assert!(!contract(&tail), "a filter step outside the owner");
    // A bypassed charge must fail.
    let tail = body.replace("budget.charge()", "remaining -= 1");
    assert!(!contract(&tail), "a charge outside the owner");
}

/// Keymeta Task 7 hazard gate (spec §17.4): an extend with no info
/// endpoints and no pendings never consults the verdict — an
/// info-free capture probes nothing. Control: an info endpoint
/// consults exactly once, then reuses the retained approval.
#[test]
fn info_gate_consults_only_when_info_returns_may_attach() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut fixture = SetFixture::new(64);
    let plain = absorb_named(&mut fixture, "a.so", &[("C_Sign", 0x2000)]);
    assert!(plain.endpoints[0].info_kind.is_none());
    let mut harness = Harness::new(64, None);
    let probes = std::sync::Arc::new(AtomicUsize::new(0));
    let counting = probes.clone();
    harness.book.set_info_return_gate(Box::new(move |_, _| {
        counting.fetch_add(1, Ordering::SeqCst);
        Ok(crate::uretprobe_hazard::ReturnProbeAdmission::for_test())
    }));
    let receipt = harness.extend(plain, &fixture.set);
    assert_eq!(ids(&receipt.attached), [0]);
    assert_eq!(probes.load(Ordering::SeqCst), 0, "no info, no probe");
    // Control: an info endpoint consults once, then reuses.
    let info = absorb_named(&mut fixture, "b.so", &[("C_GetInfo", 0x1000)]);
    assert!(info.endpoints[0].info_kind.is_some());
    let receipt = harness.extend(info, &fixture.set);
    assert_eq!(ids(&receipt.attached), [1]);
    assert_eq!(probes.load(Ordering::SeqCst), 1, "one probe");
    let more = absorb_named(&mut fixture, "c.so", &[("C_GetTokenInfo", 0x1010)]);
    let receipt = harness.extend(more, &fixture.set);
    assert_eq!(ids(&receipt.attached), [2]);
    assert_eq!(
        probes.load(Ordering::SeqCst),
        1,
        "the retained approval serves later extends"
    );
}

/// Keymeta Task 7 ring gate, drain half (5k zero-loss): five thousand
/// writer-built records across token and mechanism rows flow through
/// the bounded INFO service, decode, and join with no loss, no
/// malformed record and no refusal.
#[test]
fn info_drain_absorbs_five_thousand_records_without_loss() {
    use super::super::activation::service_inventory_info_with;
    use crate::discovery::caller_registry::{CallerId, ModuleId};
    use crate::inventory_provider_info::{InfoJoin, decode_info_record};
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_TOKEN, INFO_LAYOUT_LP64, INFO_RECORD_LEN, INFO_STATUS_OK,
        InfoHeader, encode_info_record,
    };
    use p11scope_ebpf_common::object_flow::{InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    use std::collections::VecDeque;
    // 3000 token rows (distinct slots, one caller) stay under the
    // 4096 run-wide cap; 2000 mechanism rows (25 slots × 80
    // mechanisms) stay under both the per-slot 128 and the run-wide
    // 32768 cap.
    let mut records = Vec::with_capacity(5000);
    for slot in 0..3000u64 {
        let mut struct_bytes = vec![0xAAu8; 208];
        struct_bytes[32..64].copy_from_slice(&[b'M'; 32]);
        struct_bytes[64..80].copy_from_slice(&[b'X'; 16]);
        struct_bytes[96..104].copy_from_slice(&0x06u64.to_le_bytes());
        struct_bytes[136..144].copy_from_slice(&255u64.to_le_bytes());
        struct_bytes[144..152].copy_from_slice(&4u64.to_le_bytes());
        struct_bytes[184..186].copy_from_slice(&[2, 6]);
        struct_bytes[186..188].copy_from_slice(&[2, 7]);
        records.push((INFO_KIND_TOKEN, struct_bytes, slot, 0u64));
    }
    for slot in 0..25u64 {
        for mechanism in 0..80u64 {
            let mut struct_bytes = vec![0u8; 24];
            struct_bytes[0..8].copy_from_slice(&1024u64.to_le_bytes());
            struct_bytes[8..16].copy_from_slice(&4096u64.to_le_bytes());
            struct_bytes[16..24].copy_from_slice(&1u64.to_le_bytes());
            records.push((INFO_KIND_MECHANISM, struct_bytes, slot, 0x1000 + mechanism));
        }
    }
    assert_eq!(records.len(), 5000);
    let mut feeder = VecDeque::with_capacity(5000);
    for (kind, struct_bytes, slot, mechanism) in &records {
        let base = 0x4000u64;
        let stash = InfoStart {
            info_ptr: base,
            slot: *slot,
            mechanism: *mechanism,
            kind: *kind,
            layout: INFO_LAYOUT_LP64,
            reserved: [0; 6],
        };
        let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
            let start = usize::try_from(address.wrapping_sub(base)).map_err(|_| ())?;
            out.copy_from_slice(struct_bytes.get(start..start + out.len()).ok_or(())?);
            Ok(())
        });
        let mut payload = [0u8; 120];
        let verdict = adapter_info_return(&stash, 0, LinuxLayout::Lp64, &mut payload, &mut reader);
        assert!(matches!(
            verdict,
            p11scope_ebpf_common::object_flow::InfoReturnVerdict::Emit(_)
        ));
        let header = InfoHeader {
            endpoint: 7,
            kind: *kind,
            layout: INFO_LAYOUT_LP64,
            reserved0: 0,
            host_tgid: 4242,
            reserved1: 0,
            task_cookie: 11,
            exec_id: 9,
            slot: *slot,
            mechanism: *mechanism,
        };
        let mut out = [0u8; INFO_RECORD_LEN];
        assert!(encode_info_record(
            &mut out,
            &header,
            INFO_STATUS_OK,
            &payload
        ));
        feeder.push_back(super::super::activation::InfoItem::Record(out));
    }
    let mut join = InfoJoin::new();
    let mut malformed = 0u64;
    let service = service_inventory_info_with(
        8192,
        Instant::now() + Duration::from_secs(30),
        || Ok(feeder.pop_front()),
        |record: [u8; 176]| match decode_info_record(&record) {
            Ok(decoded) => {
                join.ingest(&decoded, ModuleId(1), Some(CallerId(11)), None);
                Ok(())
            }
            Err(_) => {
                malformed += 1;
                Ok(())
            }
        },
    )
    .unwrap();
    assert_eq!(service.dispatched, 5000);
    assert_eq!(malformed, 0);
    let mut accounting = InfoRingAccounting::default();
    accounting.note_info_quantum(5000, service.dispatched as u64);
    assert_eq!(accounting.loss, 0, "zero-loss across the 5k quantum");
    let (providers, observations) = join.finish();
    assert!(providers.is_empty(), "no provider records in this gate");
    assert_eq!(observations.tokens.len(), 3000);
    assert_eq!(observations.mechanisms.len(), 2000);
    assert_eq!(
        observations.gaps,
        crate::inventory_provider_info::ProviderGaps::default()
    );
}

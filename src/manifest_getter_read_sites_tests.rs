//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-only accessor for a matching getter-read-sites observer. Hold
//! its counter array across observer exit. The app is still gated at
//! acquisition, so there is no background reader and no ring consumer.

use super::ReadFailure;
use anyhow::{Context as _, Result, ensure};
use aya::maps::{Array, Map, MapData, MapType};
use p11scope_ebpf_common::DISCOVERY_POINTERS;
use p11scope_ebpf_common::getter_reads::{CELLS, GETTERS, SITES, Site, cell};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Child;

pub(crate) struct Watch(Array<MapData, u64>);

// Only inspect map IDs held by this test's own observer. The exact
// geometry and name are checked on the acquired handle before any read.
fn candidate(info: &str) -> Option<u32> {
    let number = |name| {
        info.lines().find_map(|line| {
            let (field, value) = line.split_once(':')?;
            (field == name)
                .then(|| value.trim().parse::<u32>().ok())
                .flatten()
        })
    };
    if number("max_entries")? != CELLS {
        return None;
    }
    number("map_id")
}

// The ungated, already published and dynamic fixtures have different
// evidence rules and no matching pre-publication static barrier.
fn selected(static_pid: bool, gated: bool, prefetch: bool) -> bool {
    static_pid && gated && !prefetch
}

pub(crate) fn for_cell(
    static_pid: bool,
    gated: bool,
    prefetch: bool,
    observer: &Child,
) -> Result<Option<Watch>> {
    selected(static_pid, gated, prefetch)
        .then(|| arm(observer))
        .transpose()
}

fn arm(observer: &Child) -> Result<Watch> {
    let mut ids = BTreeSet::new();
    for entry in std::fs::read_dir(format!("/proc/{}/fdinfo", observer.id()))? {
        // An unrelated fd may disappear as the observer prepares.
        if let Ok(text) = std::fs::read_to_string(entry?.path())
            && let Some(id) = candidate(&text)
        {
            ids.insert(id);
        }
    }
    let maps = ids.into_iter().map(|id| {
        let data = MapData::from_id(id)?;
        let info = data.info()?;
        Ok(CounterMap {
            name: info.name().to_owned(),
            shape: (
                info.map_type()?,
                info.key_size(),
                info.value_size(),
                info.max_entries(),
            ),
            handle: data,
        })
    });
    let watch = Watch(Array::try_from(Map::Array(unique_map(maps)?))?);
    check_initial(&watch.finish()?)?;
    Ok(watch)
}

struct CounterMap<T> {
    name: Vec<u8>,
    shape: (MapType, u32, u32, u32),
    handle: T,
}

fn unique_map<T>(maps: impl IntoIterator<Item = Result<CounterMap<T>>>) -> Result<T> {
    let mut found = None;
    for map in maps {
        let map = map?;
        if map.name == b"GETTER_READS" {
            ensure!(found.is_none(), "multiple GETTER_READS maps");
            ensure!(
                map.shape == (MapType::Array, 4, 8, CELLS),
                "unexpected GETTER_READS shape"
            );
            found = Some(map.handle);
        }
    }
    found.context("missing GETTER_READS: build the observer with getter-read-sites")
}

fn check_initial(rows: &[ReadFailure]) -> Result<()> {
    ensure!(rows.is_empty(), "getter reads before fixture release");
    Ok(())
}

// A lost return can prevent the fixture from reaching the count check
// at all. In that case retain just the same typed field, without a
// made-up profile, ledger or comparison.
fn write_interrupted(dir: &Path, tag: &str, reads: &Result<Vec<ReadFailure>>) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("getter-{tag}-reads.json"));
    std::fs::write(path, serde_json::to_vec_pretty(&reads.as_ref().ok())?)?;
    Ok(())
}

impl Watch {
    pub(crate) fn keep_interrupted(self, dir: &Path, tag: &str) {
        if let Err(error) = write_interrupted(dir, tag, &self.finish()) {
            eprintln!(
                "could not retain getter diagnostic in {}: {error}",
                dir.display()
            );
        }
    }

    pub(crate) fn finish(&self) -> Result<Vec<ReadFailure>> {
        collect(|key| Ok(self.0.get(&key, 0)?))
    }
}

fn collect(mut get: impl FnMut(u32) -> Result<u64>) -> Result<Vec<ReadFailure>> {
    let mut failures = Vec::new();
    for (kind, getter) in GETTERS {
        for &(site, read) in SITES {
            let count = get(cell(kind, site))?;
            if count != 0 {
                failures.push(ReadFailure {
                    getter,
                    read,
                    slot: None,
                    count,
                });
            }
        }
        for ordinal in 0..DISCOVERY_POINTERS as u32 {
            let count = get(cell(kind, Site::TableSlot) + ordinal)?;
            if count != 0 {
                failures.push(ReadFailure {
                    getter,
                    read: "table_slot",
                    slot: Some(ordinal),
                    count,
                });
            }
        }
    }
    Ok(failures)
}

#[cfg(test)]
mod tests {
    use super::{
        CounterMap, MapType, ReadFailure, candidate, check_initial, collect, ensure, selected,
        unique_map, write_interrupted,
    };

    #[test]
    fn interrupted_before_judgment_keeps_only_the_typed_read_snapshot() {
        use serde_json::{Value, json};
        let parent = tempfile::tempdir().unwrap();
        let failure = collect(|key| Ok(u64::from(key == 19)));
        let unavailable = Err(anyhow::anyhow!("private detail"));
        let clean = Ok(Vec::new());
        for (tag, reads, expected) in [
            (
                "default",
                &failure,
                json!([{"getter":"C_GetFunctionList", "read":"table_slot", "slot":0, "count":1}]),
            ),
            ("both", &unavailable, Value::Null),
            ("list", &clean, json!([])),
        ] {
            let dir = parent.path().join(tag);
            write_interrupted(&dir, tag, reads).unwrap();
            let bytes = std::fs::read(dir.join(format!("getter-{tag}-reads.json"))).unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(write_interrupted(file.path(), "default", &failure).is_err());
    }

    #[test]
    fn only_a_gated_static_app_before_publication_uses_the_counters() {
        for bits in 0..8 {
            assert_eq!(
                selected(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0),
                bits == 3
            );
        }
    }

    #[test]
    fn selects_only_the_observer_map_shape() {
        let row = "map_id:\t17\nmax_entries:\t369\n";
        assert_eq!(candidate(row), Some(17));
        for bad in [
            row.replace("369", "368"),
            row.replace("369", "370"),
            row.replace("17", "not-a-number"),
            row.replace("map_id", "prog_id"),
            row.replace("max_entries", "other_max_entries"),
        ] {
            assert_eq!(candidate(&bad), None);
        }
    }

    #[test]
    fn requires_exactly_one_matching_fresh_map() {
        let good = || CounterMap {
            name: b"GETTER_READS".to_vec(),
            shape: (MapType::Array, 4, 8, 369),
            handle: 17,
        };
        let other = || CounterMap {
            name: b"GETTER_READS2".to_vec(),
            handle: 19,
            ..good()
        };
        assert_eq!(unique_map([Ok(other()), Ok(good())]).unwrap(), 17);
        assert!(unique_map([Ok(other())]).is_err());
        assert!(unique_map([Ok(good()), Ok(good())]).is_err());
        assert!(unique_map([Ok(good()), Err(anyhow::anyhow!("lost map"))]).is_err());
        for shape in [
            (MapType::Hash, 4, 8, 369),
            (MapType::Array, 8, 8, 369),
            (MapType::Array, 4, 4, 369),
            (MapType::Array, 4, 8, 368),
            (MapType::Array, 4, 8, 370),
        ] {
            assert!(unique_map([Ok(CounterMap { shape, ..good() })]).is_err());
        }
        check_initial(&[]).unwrap();
        let stale = collect(|key| Ok(u64::from(key == 368))).unwrap();
        assert!(check_initial(&stale).is_err());
    }

    #[test]
    fn a_missing_snapshot_or_private_loss_cannot_pass_a_clean_public_report() {
        use super::super::{JudgedCell, check_evidence_inner, failure_record};
        use serde_json::json;
        use std::path::Path;

        let report = json!({"evidence": {
            "gap_classes": {"observation": {"causes": ["unprotected_live_windows"]}},
            "skipped": [], "discovery_read_failures": 0, "unprotected_live_windows": 1
        }});
        let mut cell = JudgedCell {
            tag: "both",
            report: &report,
            done: "DONE C_GetFunctionList=1 C_GetInterface=1",
            log: Path::new("log"),
            manifest: Path::new("manifest"),
            keep_dir: Path::new("keep"),
            reads: None,
        };
        let clean = Ok(Vec::new());
        cell.reads = Some(&clean);
        assert!(check_evidence_inner(&cell, &[], &[]).is_ok());
        let error = Err(anyhow::anyhow!("private detail"));
        let loss = collect(|key| Ok(u64::from(key == 127)));
        for (reads, expected) in [
            (&error, json!(null)),
            (
                &loss,
                json!([{"getter":"C_GetInterface", "read":"request_name", "slot":null, "count":1}]),
            ),
        ] {
            cell.reads = Some(reads);
            let mismatch = check_evidence_inner(&cell, &[], &[]).unwrap_err();
            assert_eq!(mismatch.check, "discovery-read-sites");
            let record = failure_record(&cell, &mismatch);
            assert_eq!(record.get("discovery_reads"), Some(&expected));
            assert_eq!(record["got"], expected);
        }
    }

    #[test]
    fn exact_typed_reads_cover_the_whole_map_and_propagate_failures() {
        let labels = [
            "argument_0",
            "argument_1",
            "argument_2",
            "argument_3",
            "request_name",
            "request_version",
            "list_count",
            "list_extent",
            "output_word",
            "null_output",
            "interface_triple",
            "returned_name",
            "null_table",
            "table_header",
            "slot_address",
            "slot_bounds",
            "direct_layout",
            "indirect_layout",
            "export_layout",
        ];
        let mut expected = Vec::new();
        for getter in ["C_GetFunctionList", "C_GetInterface", "C_GetInterfaceList"] {
            for read in labels {
                expected.push(ReadFailure {
                    getter,
                    read,
                    slot: None,
                    count: expected.len() as u64 + 1,
                });
            }
            for slot in 0..104 {
                expected.push(ReadFailure {
                    getter,
                    read: "table_slot",
                    slot: Some(slot),
                    count: expected.len() as u64 + 1,
                });
            }
        }
        assert_eq!(collect(|key| Ok(u64::from(key) + 1)).unwrap(), expected);
        assert!(collect(|_| Ok(0)).unwrap().is_empty());
        for failed in [0, 18, 19, 122, 123, 245, 246, 368] {
            assert!(
                collect(|key| {
                    ensure!(key != failed, "counter unavailable");
                    Ok(0)
                })
                .is_err()
            );
        }
    }
}

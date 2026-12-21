//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! None/Some inventory document pairs for real-validator schema checks.
//!
//! Each test renders full inventory documents through the production
//! serializers ([`render_json_from_presentation`] plus the native and
//! identity observation notes, exactly as `finish_output` assembles
//! them) and checks them into `tests/fixtures/nullable-pairs/`. The
//! Python nullable-pairs suite validates every fixture with a real
//! JSON Schema 2020-12 validator, so a schema clause that rejects
//! producer output fails there.
//!
//! Design: the None document carries null at every nullable site the
//! producer can null, and omits every conditional key without nullable
//! children; the harness-built members it cannot host are added as
//! explicit rows (a second edge/module/caller per alternate shape, so
//! no per-row tension exists). The Some document populates every
//! option and conditional. Three deviations from literal
//! all-None/all-Some are forced by producer-real shapes: provider
//! reasons (refused in None, success in Some), caller metadata
//! reasons (pending nulls in None, sampled values in Some), and
//! scope (system nulls in None, pid strings in Some).
//! Fixtures are blessed with `BLESS=1`; otherwise regeneration must
//! match the committed bytes exactly.

use super::{note_identity_observation, note_native_observation, render_json_from_presentation};
use crate::attach::BackendSelection;
include!("nullable_pairs_tests/part_001.rs");
include!("nullable_pairs_tests/part_002.rs");

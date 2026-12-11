<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> -->
# Fixture callers (anchor killing tests, never shipped)

## 1. Fixture sites

| Row | In-tree site | Needs | Maps to |
|---|---|---|---|
| 1.1 | `src/a.rs:6` `Widget::make`. Sites: `src/a.rs::Widget::make` | fixture | nothing |
| 1.2 | `src/c.rs:9` `Meter::read` calls `fstat`. Sites: `src/c.rs::Meter::read::"fstat"` | fixture | nothing |
| 1.19 | Representative patterns; full list below. | fixture | nothing |

Full production list (one bullet):

- `src/b.rs:12` `helper` the bullet site.

## 2. End

## 7. Fixture debt

- Audited fixture neighbor. Sites: `src/b.rs::Gadget::make`
- Prose bullet without sites.

## 8. End

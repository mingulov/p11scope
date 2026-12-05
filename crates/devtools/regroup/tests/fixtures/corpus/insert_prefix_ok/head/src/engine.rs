//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
mod prearm_watch;
use self::prearm_watch::PrearmWatchState;
pub struct Engine {
    keep: u32,
    prearm_watch: PrearmWatchState,
}
impl Engine {
    fn empty() -> Self {
        Self {
            keep: 0,
            prearm_watch: PrearmWatchState {
                prearm: 1,
            },
        }
    }
    fn sum(&self) -> u32 {
        self.prearm_watch.prearm + self.keep
    }
}

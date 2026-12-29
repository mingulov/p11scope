//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Why a file gets no hooks. The text comes only from here.

/// A container changed the times or the mode of its library, and a program loaded
/// that copy while another one still uses the file from before.
pub const SECOND_COPY_REASON: &str = "a program loaded a changed copy of a provider file while another program still used the file from before; both have one number, and calls through one of them are missing until it was hooked as well";

/// What is held stays in every case but [`Self::Forged`], where nobody can say
/// any more which file a program has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRefusal {
    /// The kernel could not say whether it is a file that is held.
    NotProven,
    /// Two different files with the same bytes claim one number, and none of
    /// them is a copy that a container made.
    Forged,
    /// It is written right now.
    StillChanging,
    /// Somebody has it open for writing.
    OpenForWriting,
    /// A copy beside the file before it: that one has to be read again first.
    CopyWaits,
    /// Another file has the number, and nothing says how they belong together.
    OtherFile,
    /// The library and its copy are held already.
    ThirdFile,
}

impl FileRefusal {
    pub const fn text(self) -> &'static str {
        match self {
            Self::NotProven => {
                "the kernel could not say whether this is the file that is watched under the same \
                 number already; that one stays, and if they are two, calls through this one are \
                 missing until that is known"
            }
            Self::Forged => {
                "two different files with the same bytes have one number; which one a program uses \
                 is not known"
            }
            Self::StillChanging => "a library file is changing; it is hooked again once it is read",
            Self::OpenForWriting => {
                "a library file is open for writing; calls into it are not counted until it is \
                 closed"
            }
            Self::CopyWaits => SECOND_COPY_REASON,
            Self::OtherFile => {
                "another file is watched under the same number already; that one stays, and calls \
                 through this one are not counted"
            }
            Self::ThirdFile => {
                "a library and its changed copy are watched under the same number already; calls \
                 through a third file are not counted"
            }
        }
    }
}

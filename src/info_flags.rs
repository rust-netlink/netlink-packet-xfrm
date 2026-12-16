// SPDX-License-Identifier: MIT

use bitflags::bitflags;

bitflags! {
    /// Flags of the SAD and SPD info messages.
    ///
    /// These are the `u32` flags of `XFRM_MSG_GETSADINFO`,
    /// `XFRM_MSG_NEWSADINFO`, `XFRM_MSG_GETSPDINFO` and
    /// `XFRM_MSG_NEWSPDINFO`. The kernel defines no individual flag bits: it
    /// copies the request flags into the reply and ignores them when
    /// setting SPD info. iproute2 always sends [`XfrmInfoFlags::All`].
    /// Unknown flags are preserved when parsing. The default is
    /// [`XfrmInfoFlags::All`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub struct XfrmInfoFlags: u32 {
        /// All flags set (`0xFFFFFFFF`), the value sent by iproute2.
        const All = u32::MAX;
        const _ = !0;
    }
}

impl Default for XfrmInfoFlags {
    fn default() -> Self {
        Self::All
    }
}

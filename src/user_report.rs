// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{SelectorBuffer, XfrmSelector, XFRM_SELECTOR_LEN};
/// The fixed `xfrm_user_report` payload of a report notification.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserReport {
    /// IP protocol number of the reported packet.
    pub proto: u8,
    /// Selector of the reported packet.
    pub selector: XfrmSelector,
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct UserReportBuffer {
    proto: u8,
    padding: [u8; 3],
    selector: [u8; XFRM_SELECTOR_LEN],
}

impl XfrmUserReport {
    /// Parse report information from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserReportBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserReportBuffer>(),
                )
            })?;
        let selector = XfrmSelector::parse(&raw.selector[..])
            .context("failed to parse selector")?;
        Ok(Self {
            proto: raw.proto,
            selector,
        })
    }
}

impl From<&XfrmUserReport> for UserReportBuffer {
    fn from(value: &XfrmUserReport) -> Self {
        let mut selector = [0u8; XFRM_SELECTOR_LEN];
        selector
            .copy_from_slice(SelectorBuffer::from(&value.selector).as_bytes());
        Self {
            proto: value.proto,
            padding: [0; 3],
            selector,
        }
    }
}

impl Emitable for XfrmUserReport {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserReportBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

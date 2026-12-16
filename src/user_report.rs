// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    SelectorBuffer, XfrmSelector, XfrmStateProtocol, XFRM_SELECTOR_LEN,
};
/// The fixed `xfrm_user_report` payload of a report notification.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserReport {
    /// Transform protocol that raised the report.
    ///
    /// The kernel reports IPv6 mobility events with
    /// [`XfrmStateProtocol::DestinationOptions`] or
    /// [`XfrmStateProtocol::Routing`].
    pub protocol: XfrmStateProtocol,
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
    /// Create report information from its fields.
    pub fn new(protocol: XfrmStateProtocol, selector: XfrmSelector) -> Self {
        Self { protocol, selector }
    }
}

impl Parseable<[u8]> for XfrmUserReport {
    /// Parse report information from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
            protocol: XfrmStateProtocol::from(raw.proto),
            selector,
        })
    }
}

impl TryFrom<&XfrmUserReport> for UserReportBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserReport) -> Result<Self, Self::Error> {
        let mut selector = [0u8; XFRM_SELECTOR_LEN];
        selector.copy_from_slice(
            SelectorBuffer::try_from(&value.selector)?.as_bytes(),
        );
        Ok(Self {
            proto: value.protocol.into(),
            padding: [0; 3],
            selector,
        })
    }
}

impl Emitable for XfrmUserReport {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserReportBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

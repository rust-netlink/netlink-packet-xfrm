// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, AsyncEventIdBuffer,
    XfrmAsyncEventId, XfrmAttribute,
};
/// An `XFRM_MSG_NEWAE` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmNewAsyncEventMessage {
    /// Identity of the async event to update.
    pub id: XfrmAsyncEventId,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmNewAsyncEventMessage {
    /// Create an async event update from its fixed-size identity.
    pub fn new(id: XfrmAsyncEventId) -> Self {
        Self {
            id,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmNewAsyncEventMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.id.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmNewAsyncEventMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<AsyncEventIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let id = XfrmAsyncEventId::parse(header)
            .context("failed to parse monitor new async event id")?;
        Ok(Self {
            id,
            attributes: VecXfrmAttribute::parse(tail)
                .context(
                    "failed to parse monitor new async event message NLAs",
                )?
                .0,
        })
    }
}

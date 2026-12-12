// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, AsyncEventId,
    AsyncEventIdBuffer, XfrmAttribute,
};
/// An `XFRM_MSG_GETAE` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct GetAsyncEventMessage {
    /// Identity of the async event to query.
    pub id: AsyncEventId,
    /// Additional attributes such as `XFRMA_MARK`.
    pub nlas: Vec<XfrmAttribute>,
}

impl GetAsyncEventMessage {
    /// Create an async event query from its fixed-size identity.
    pub fn new(id: AsyncEventId) -> Self {
        Self {
            id,
            nlas: Vec::new(),
        }
    }
}

impl Emitable for GetAsyncEventMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.id.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for GetAsyncEventMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<AsyncEventIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let id = AsyncEventId::parse(header)
            .context("failed to parse monitor get async event id")?;
        Ok(Self {
            id,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor get async event NLAs")?
                .0,
        })
    }
}

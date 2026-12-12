// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, AsyncEventId,
    AsyncEventIdBuffer, XfrmAttribute,
};
/// An `XFRM_MSG_NEWAE` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NewAsyncEventMessage {
    /// Identity of the async event to update.
    pub id: AsyncEventId,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for NewAsyncEventMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.id.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for NewAsyncEventMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<AsyncEventIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let id = AsyncEventId::parse(header)
            .context("failed to parse monitor new async event id")?;
        Ok(Self {
            id,
            nlas: VecXfrmAttribute::parse(tail)
                .context(
                    "failed to parse monitor new async event message NLAs",
                )?
                .0,
        })
    }
}

// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttrs, split_fixed, AsyncEventId, AsyncEventIdBuffer,
    XfrmAttrs,
};
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NewAsyncEventMessage {
    pub id: AsyncEventId,
    pub nlas: Vec<XfrmAttrs>,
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
        let (header, tail) = split_fixed(buf, header_len)?;
        let id = AsyncEventId::parse(header)
            .context("failed to parse monitor new async event id")?;
        Ok(Self {
            id,
            nlas: VecXfrmAttrs::parse(tail)
                .context(
                    "failed to parse monitor new async event message NLAs",
                )?
                .0,
        })
    }
}

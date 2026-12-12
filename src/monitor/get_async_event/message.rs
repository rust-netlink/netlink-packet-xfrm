// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{split_fixed, AsyncEventId, AsyncEventIdBuffer};
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct GetAsyncEventMessage {
    pub id: AsyncEventId,
}

impl Emitable for GetAsyncEventMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.id.emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for GetAsyncEventMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<AsyncEventIdBuffer>();
        let (header, _) = split_fixed(buf, header_len)?;
        let id = AsyncEventId::parse(header)
            .context("failed to parse monitor get async event id")?;
        Ok(Self { id })
    }
}

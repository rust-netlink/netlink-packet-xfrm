// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{split_fixed, UserMapping, UserMappingBuffer};
/// An `XFRM_MSG_MAPPING` NAT-T mapping notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct MappingMessage {
    /// Details of the mapping change.
    pub map: UserMapping,
}

impl Emitable for MappingMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.map.emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for MappingMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserMappingBuffer>();
        let (header, _) = split_fixed(buf, header_len)?;
        let map = UserMapping::parse(header)
            .context("failed to parse monitor mapping message info")?;
        Ok(Self { map })
    }
}
